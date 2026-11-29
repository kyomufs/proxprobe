package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/kyomufs/proxprobe/internal/model"
)

// MihomoConfig — параметры запуска ядра для проверки.
type MihomoConfig struct {
	CorePath    string
	MixedPort   int
	ControlPort int
	TestURL     string
	Timeout     time.Duration
	Concurrency int
	// DNS — серверы, которыми ядро резолвит имена узлов и цели запроса.
	// Пусто — DefaultDNS.
	DNS []string
	// InterfaceName — физический интерфейс для исходящих соединений ядра.
	// Пусто — ядро ходит по системным маршрутам; под TUN-клиентом это
	// уводит замер в чужой туннель.
	InterfaceName string
	// Progress вызывается периодически с числом проверенных узлов батча.
	Progress func(done, total int)
}

// DefaultDNS — серверы по умолчанию для ядра и TCP-проверки.
//
// Системный резолвер здесь не годится: на машине с TUN-клиентом (mihomo,
// FlClash, sing-box) он отдаёт fake-IP из 198.18.0.0/15. Ядро тогда честно
// соединяется с 198.18.x через чужой туннель, и замер принадлежит каналу
// хоста, а не узлу.
var DefaultDNS = []string{"1.1.1.1", "8.8.8.8"}

// Defaults возвращает параметры по умолчанию.
func Defaults() MihomoConfig {
	return MihomoConfig{
		MixedPort:   17890,
		ControlPort: 19090,
		TestURL:     "https://www.gstatic.com/generate_204",
		Timeout:     HTTPTimeout,
		Concurrency: HTTPJobs,
		DNS:         DefaultDNS,
	}
}

// FindCore ищет бинарь ядра в PATH.
//
// Отдельная функция, потому что ошибка «ядро не найдено» должна объяснять,
// что включить, а не выглядеть как ошибка запуска процесса.
func FindCore(name string) (string, error) {
	if name == "" {
		name = "mihomo"
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf(
			"core %q not found in PATH: enable services.%s (NixOS) or install it manually", name, name)
	}
	return path, nil
}

// mihomoDoc — тестовый конфиг ядра: прокси, API и явный DNS.
//
// DNS задаётся не для красоты: без блока ядро берёт системный резолвер, а тот
// под TUN-клиентом отдаёт fake-IP (см. DefaultDNS), и вся проба меряет чужой
// туннель.
type mihomoDoc struct {
	MixedPort          int    `yaml:"mixed-port"`
	AllowLan           bool   `yaml:"allow-lan"`
	Mode               string `yaml:"mode"`
	LogLevel           string `yaml:"log-level"`
	ExternalController string `yaml:"external-controller"`
	UnifiedDelay       bool   `yaml:"unified-delay"`
	TCPConcurrent      bool   `yaml:"tcp-concurrent"`
	// InterfaceName привязывает исходящие соединения ядра к физическому
	// интерфейсу. Под TUN-клиентом это обязательно: без привязки запрос к
	// узлу уходит в чужой туннель по policy routing, ядро соединяется с
	// самим собой через хостовый клиент, и замер получает мёртвые узлы при
	// живых: без привязки прошёл 1 узел из 143, с привязкой задержку
	// отдали все проверенные.
	InterfaceName string           `yaml:"interface-name,omitempty"`
	DNS           mihomoDNS        `yaml:"dns"`
	Proxies       []map[string]any `yaml:"proxies"`
	Rules         []string         `yaml:"rules"`
}

// mihomoDNS — блок DNS ядра.
//
// enhanced-mode: normal, а не fake-ip: имена узлов и цели должны разрешаться
// в настоящие адреса, иначе запрос уходит на подставной адрес чужого TUN.
type mihomoDNS struct {
	Enable            bool     `yaml:"enable"`
	IPv6              bool     `yaml:"ipv6"`
	EnhancedMode      string   `yaml:"enhanced-mode"`
	Nameserver        []string `yaml:"nameserver"`
	DefaultNameserver []string `yaml:"default-nameserver"`
}

// dnsBlock собирает блок DNS из списка серверов; пустой список — DefaultDNS.
func dnsBlock(servers []string) mihomoDNS {
	if len(servers) == 0 {
		servers = DefaultDNS
	}
	return mihomoDNS{
		Enable:            true,
		IPv6:              false,
		EnhancedMode:      "normal",
		Nameserver:        servers,
		DefaultNameserver: servers,
	}
}

// BatchSize — сколько узлов отдаётся ядру за один запуск.
//
// Ядро разбирает конфиг целиком и падает на первой неверной записи, теряя
// весь файл. Батч ограничивает цену такой ошибки: один плохой узел стоит
// BatchSize проверок, а не всех 8000.
const BatchSize = 500

// Mihomo прогоняет узлы через реальный туннель.
//
// Живость определяется встроенным в ядро замером: GET /proxies/{name}/delay
// поднимает соединение через конкретный узел и возвращает RTT. Замеры
// независимы, поэтому идут параллельно — в отличие от переключения
// селектора, где узлы пришлось бы проверять по одному.
func Mihomo(ctx context.Context, nodes []model.Node, cfg MihomoConfig) ([]Result, error) {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = HTTPJobs
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = HTTPTimeout
	}

	var all []Result
	var lastErr error

	for start := 0; start < len(nodes); start += BatchSize {
		end := min(start+BatchSize, len(nodes))
		if err := ctx.Err(); err != nil {
			return all, err
		}

		results, err := mihomoBatch(ctx, nodes[start:end], cfg)
		if err != nil {
			// Ошибки окружения (ядро не найдено, порты заняты чужим
			// процессом) — не «плохие узлы», а невозможность проверить
			// хоть один. Если их проглотить, прогон вернёт тысячу
			// batch-failed и выглядит как «все узлы мертвы», хотя дело было
			// в занятом порту.
			if isSetupError(err) {
				return nil, err
			}
			lastErr = err
			for _, n := range nodes[start:end] {
				all = append(all, Result{
					ID: n.ID, Name: n.Name, Server: n.Server, Port: n.Port, Proto: n.Proto,
					Error: "batch-failed: " + err.Error(),
				})
			}
			continue
		}
		all = append(all, results...)
	}

	if len(all) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return all, nil
}

// isSetupError сообщает, что ошибка относится к окружению прогона, а не к
// узлам: ядро недоступно или его порты заняты.
func isSetupError(err error) bool {
	msg := err.Error()
	for _, marker := range []string{
		"not found in PATH",
		"is busy",
		"cannot start",
		"cannot create run dir",
		"cannot render core config",
		"REST API did not come up",
		"no core-compatible nodes",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func mihomoBatch(ctx context.Context, nodes []model.Node, cfg MihomoConfig) ([]Result, error) {
	supported := make([]model.Node, 0, len(nodes))
	unsupported := make([]Result, 0)

	for _, n := range nodes {
		ok, reason := CoreCompatible(n)
		if ok {
			// Имя шифра приводится к нотации ядра здесь, а не в парсере:
			// каноническая модель хранит то, что было в источнике.
			if n.Proto == model.ProtoSS {
				n.Method = NormaliseCipher(n.Method)
			}
			supported = append(supported, n)
			continue
		}
		unsupported = append(unsupported, Result{
			ID: n.ID, Name: n.Name, Server: n.Server, Port: n.Port, Proto: n.Proto,
			Error: "unsupported-by-core: " + reason,
		})
	}
	if len(supported) == 0 {
		return unsupported, nil
	}

	corePath, err := FindCore(cfg.CorePath)
	if err != nil {
		return nil, err
	}

	runDir, err := os.MkdirTemp("", "mihomo-probe-")
	if err != nil {
		return nil, fmt.Errorf("probe: cannot create run dir: %w", err)
	}
	defer os.RemoveAll(runDir)

	// Порты проверяются ДО старта. Если их держит чужое ядро (параллельный
	// прогон, живой клиент), наш процесс поднимется без инбаунда, а проба
	// будет ходить через чужое ядро и мерить чужие узлы.
	if err := portsFree(cfg); err != nil {
		return nil, err
	}

	configPath := filepath.Join(runDir, "config.yaml")
	coreNames, skipped, err := writeMihomoConfig(configPath, supported, cfg)
	if err != nil {
		return nil, err
	}
	for _, n := range skipped {
		unsupported = append(unsupported, Result{
			ID: n.ID, Name: n.Name, Server: n.Server, Port: n.Port, Proto: n.Proto,
			Error: "unsupported-by-core: core cannot represent this node",
		})
	}

	cmd := exec.CommandContext(ctx, corePath, "-d", runDir, "-f", configPath)
	// Вывод ядра идёт и в stderr (его видно в логе прогона), и в кольцевой
	// буфер: когда ядро падает на разборе конфига, причина остаётся в его
	// последних строках, а без буфера проба сообщает только «REST API did not
	// come up» — то есть не говорит ни что именно не так, ни в каком узле.
	coreLog := &tailBuffer{limit: 4096}
	cmd.Stdout = io.MultiWriter(os.Stderr, coreLog)
	cmd.Stderr = io.MultiWriter(os.Stderr, coreLog)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("probe: cannot start %s: %w", corePath, err)
	}
	defer stopProcess(cmd)

	base := fmt.Sprintf("http://127.0.0.1:%d", cfg.ControlPort)
	if err := waitForCore(ctx, base, 15*time.Second, coreLog); err != nil {
		return nil, err
	}

	checked := delayProbe(ctx, supported, cfg, base, coreNames)
	return append(checked, unsupported...), nil
}

// portsFree проверяет, что mixed-port и external-controller свободны.
//
// Занятый порт означает, что поднимется не наш стек: ядро останется без
// инбаунда, а проба будет ходить через чужое ядро и мерить чужие узлы.
// Проверка идёт через Listen: свободный порт как раз отвечает отказом, а
// «connect не отдал ECONNREFUSED» занятость не доказывает.
func portsFree(cfg MihomoConfig) error {
	for _, p := range []struct {
		port int
		what string
	}{
		{cfg.MixedPort, "mixed-port"},
		{cfg.ControlPort, "external-controller"},
	} {
		addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(p.port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("probe: %s %d is busy: another core holds it, stop it or change the port", p.what, p.port)
		}
		_ = ln.Close()
	}
	return nil
}

// writeMihomoConfig генерирует тестовый конфиг и возвращает имена, под
// которыми узлы объявлены в нём, — по ID узла, — вместе со списком узлов,
// которым ядро не может дать запись.
//
// Имена узлов делаются уникальными: mihomo отвергает ВЕСЬ конфиг, если два
// прокси названы одинаково, а в публичных подписках повтор названий — норма
// (разные серверы с одинаковым названием локации).
//
// Карта возвращается наружу, потому что замер ходит в
// /proxies/{name}/delay: повторная уникализация на стороне пробы разошлась
// бы с конфигом на первом же дубле, и замер ушёл бы на чужой сервер.
func writeMihomoConfig(path string, nodes []model.Node, cfg MihomoConfig) (map[string]string, []model.Node, error) {
	doc := mihomoDoc{
		MixedPort: cfg.MixedPort,
		AllowLan:  false,
		// Режим rule с MATCH,DIRECT: трафик хоста сюда не идёт, а замер
		// /delay обращается к узлу напрямую и от правил не зависит.
		Mode:               "rule",
		LogLevel:           "warning",
		ExternalController: fmt.Sprintf("127.0.0.1:%d", cfg.ControlPort),
		UnifiedDelay:       true,
		TCPConcurrent:      true,
		InterfaceName:      cfg.InterfaceName,
		DNS:                dnsBlock(cfg.DNS),
		Proxies:            make([]map[string]any, 0, len(nodes)),
		Rules:              []string{"MATCH,DIRECT"},
	}

	used := map[string]int{}
	byID := make(map[string]string, len(nodes))
	var skipped []model.Node
	for _, n := range nodes {
		proxy, err := proxyForCore(n)
		if err != nil {
			// Узел, который ядру отдать нельзя, не исчезает молча: он
			// возвращается вызывающей стороне как непроверенный.
			skipped = append(skipped, n)
			continue
		}
		name := coreName(n.Name, used)
		proxy["name"] = name
		doc.Proxies = append(doc.Proxies, proxy)
		byID[n.ID] = name
	}

	if len(byID) == 0 {
		return nil, skipped, fmt.Errorf("probe: no core-compatible nodes to build config")
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, skipped, fmt.Errorf("probe: cannot render core config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, skipped, err
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		return nil, skipped, err
	}
	return byID, skipped, nil
}

// coreName возвращает имя, под которым узел виден в REST API ядра.
// Должно совпадать с тем, что записано в конфиг.
func coreName(name string, seen map[string]int) string {
	count := seen[name]
	seen[name]++
	if count == 0 {
		return name
	}
	return fmt.Sprintf("%s #%d", name, count+1)
}

// delayProbe замеряет каждый узел через REST API ядра.
//
// Запросы независимы: /delay не трогает глобальное состояние ядра, поэтому
// узлы проверяются параллельно, а не по одному.
func delayProbe(ctx context.Context, nodes []model.Node, cfg MihomoConfig, base string, coreNames map[string]string) []Result {
	results := make([]Result, len(nodes))
	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup
	var done atomic.Int64

	for i, n := range nodes {
		wg.Add(1)
		go func(i int, n model.Node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := Result{ID: n.ID, Name: n.Name, Server: n.Server, Port: n.Port, Proto: n.Proto}
			coreNodeName := coreNames[n.ID]
			delay, err := delayOne(ctx, base, coreNodeName, cfg.TestURL, cfg.Timeout)
			if err != nil {
				res.Error = err.Error()
			} else {
				res.OK = true
				res.DelayMs = delay
			}
			results[i] = res
			done.Add(1)
		}(i, n)
	}

	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if cfg.Progress != nil {
					cfg.Progress(int(done.Load()), len(nodes))
				}
			}
		}
	}()

	wg.Wait()
	close(stop)
	return results
}

// delayOne просит ядро замерить узел и возвращает RTT в миллисекундах.
//
// Ошибка содержит текст ядра: на 504 там лежит причина (таймаут, обрыв TLS,
// отказ цели), и она важнее кода ответа.
func delayOne(ctx context.Context, base, name, testURL string, timeout time.Duration) (float64, error) {
	query := url.Values{}
	query.Set("url", testURL)
	query.Set("timeout", fmt.Sprint(timeout.Milliseconds()))
	endpoint := base + "/proxies/" + url.PathEscape(name) + "/delay?" + query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	client := &http.Client{Timeout: timeout + 3*time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var out struct {
		Delay int `json:"delay"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return 0, fmt.Errorf("cannot parse delay response: %w", err)
	}
	if out.Delay <= 0 {
		return 0, fmt.Errorf("no delay in response: %s", strings.TrimSpace(string(body)))
	}
	return float64(out.Delay), nil
}

// proxyForCore собирает запись прокси для ядра.
//
// Имя узла сохраняется как есть, включая эмодзи: REST API принимает
// percent-encoded имена.
func proxyForCore(n model.Node) (map[string]any, error) {
	if raw, ok := n.Raw["clash"].(map[string]any); ok && len(raw) > 0 {
		proxy := map[string]any{}
		for k, v := range raw {
			proxy[k] = v
		}
		proxy["name"] = n.Name
		return proxy, nil
	}

	proxy := map[string]any{"name": n.Name, "server": n.Server, "port": n.Port}
	switch n.Proto {
	case model.ProtoVLESS:
		proxy["type"] = "vless"
		proxy["uuid"] = n.UUID
		if n.Flow != "" {
			proxy["flow"] = n.Flow
		}
	case model.ProtoVMess:
		proxy["type"] = "vmess"
		proxy["uuid"] = n.UUID
		proxy["alterId"] = n.AlterID
		proxy["cipher"] = orDefault(n.Method, "auto")
	case model.ProtoTrojan:
		proxy["type"] = "trojan"
		proxy["password"] = n.Password
	case model.ProtoSS:
		proxy["type"] = "ss"
		proxy["cipher"] = n.Method
		proxy["password"] = n.Password
	case model.ProtoSocks5:
		proxy["type"] = "socks5"
		if n.UUID != "" {
			proxy["username"] = n.UUID
			proxy["password"] = n.Password
		}
	case model.ProtoHysteria2:
		proxy["type"] = "hysteria2"
		proxy["password"] = n.Password
		if n.Obfs != "" {
			proxy["obfs"] = n.Obfs
		}
		if n.ObfsPassword != "" {
			proxy["obfs-password"] = n.ObfsPassword
		}
	case model.ProtoTuic:
		proxy["type"] = "tuic"
		proxy["uuid"] = n.UUID
		proxy["password"] = n.Password
	default:
		return nil, fmt.Errorf("probe: protocol %q is not supported by core", n.Proto)
	}

	if n.Network == model.NetWS {
		ws := map[string]any{"path": n.Path}
		if n.Host != "" {
			ws["headers"] = map[string]string{"Host": n.Host}
		}
		proxy["network"] = "ws"
		proxy["ws-opts"] = ws
	} else if n.Network == model.NetGRPC {
		proxy["network"] = "grpc"
		proxy["grpc-opts"] = map[string]any{"grpc-service-name": n.ServiceName}
	}

	switch n.Security {
	case model.SecTLS:
		proxy["tls"] = true
		if n.SNI != "" {
			proxy["servername"] = n.SNI
		}
		if n.Fingerprint != "" {
			proxy["client-fingerprint"] = n.Fingerprint
		}
	case model.SecReality:
		proxy["tls"] = true
		if n.SNI != "" {
			proxy["servername"] = n.SNI
		}
		reality := map[string]any{"public-key": n.PublicKey}
		if n.ShortID != "" {
			reality["short-id"] = n.ShortID
		}
		proxy["reality-opts"] = reality
		proxy["client-fingerprint"] = orDefault(n.Fingerprint, "chrome")
	}
	if len(n.ALPN) > 0 {
		proxy["alpn"] = n.ALPN
	}
	if n.Insecure {
		proxy["skip-cert-verify"] = true
	}
	return proxy, nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// stopProcess гасит ядро и не ждёт его бесконечно.
func stopProcess(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
	}
}

// waitForCore ждёт, пока REST API ядра ответит.
//
// Если ядро вышло раньше срока, ждать бессмысленно: причина уже лежит в его
// логе — именно она объясняет, какой узел не понравился ядру.
func waitForCore(ctx context.Context, base string, timeout time.Duration, coreLog *tailBuffer) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: time.Second}
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		resp, err := client.Get(base + "/version")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if line := lastFatal(coreLog.String()); line != "" {
			return fmt.Errorf("probe: core exited: %s", line)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("probe: core REST API did not come up within %s", timeout)
}

// lastFatal достаёт последнюю строку уровня fatal/error из лога ядра.
func lastFatal(log string) string {
	var found string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "level=fatal") || strings.Contains(line, "level=error") {
			found = strings.TrimSpace(line)
		}
	}
	return found
}

// tailBuffer хранит последние limit байт записанного.
type tailBuffer struct {
	limit int
	buf   []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.limit {
		b.buf = b.buf[len(b.buf)-b.limit:]
	}
	return len(p), nil
}

func (b *tailBuffer) String() string { return string(b.buf) }
