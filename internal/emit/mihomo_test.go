package emit

import (
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/kyomufs/proxprobe/internal/model"
)

// mihomoDocShape — то, что должно оказаться в файле ядра.
type mihomoDocShape struct {
	MixedPort          int    `yaml:"mixed-port"`
	BindAddress        string `yaml:"bind-address"`
	ExternalController string `yaml:"external-controller"`
	Mode               string `yaml:"mode"`
	Proxies            []struct {
		Name string `yaml:"name"`
	} `yaml:"proxies"`
	Groups []struct {
		Name    string   `yaml:"name"`
		Type    string   `yaml:"type"`
		Proxies []string `yaml:"proxies"`
	} `yaml:"proxy-groups"`
	Listeners []struct {
		Name   string `yaml:"name"`
		Type   string `yaml:"type"`
		Listen string `yaml:"listen"`
		Port   int    `yaml:"port"`
		Proxy  string `yaml:"proxy"`
	} `yaml:"listeners"`
	Rules []string `yaml:"rules"`
}

func parseMihomo(t *testing.T, body []byte) mihomoDocShape {
	t.Helper()
	var doc mihomoDocShape
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("generated core profile does not parse: %v", err)
	}
	return doc
}

func TestMihomoPinsAddressesTheGatewayExpects(t *testing.T) {
	body, err := Mihomo([]model.Node{sampleNode("NL 1", "first.example.com")})
	if err != nil {
		t.Fatalf("Mihomo returned error: %v", err)
	}
	doc := parseMihomo(t, body)

	// Порт и контроллер — часть контракта с шлюзом: он стучится на 7891 и
	// переключает группу через 9091. Ядро без этих полей поднялось бы на
	// своих умолчаниях, и связь разошлась бы молча.
	if doc.MixedPort != MihomoPort {
		t.Errorf("mixed-port = %d, want %d", doc.MixedPort, MihomoPort)
	}
	if doc.ExternalController != MihomoController {
		t.Errorf("external-controller = %q, want %q", doc.ExternalController, MihomoController)
	}
	if doc.BindAddress != "127.0.0.1" {
		t.Errorf("bind-address = %q, want loopback only", doc.BindAddress)
	}
	if doc.Mode != "rule" {
		t.Errorf("mode = %q, want rule", doc.Mode)
	}
	if len(doc.Rules) != 1 || doc.Rules[0] != "MATCH,"+MihomoGroup {
		t.Errorf("rules = %v, want one MATCH,%s", doc.Rules, MihomoGroup)
	}
}

func TestMihomoGroupStartsWithDirect(t *testing.T) {
	body, err := Mihomo([]model.Node{
		sampleNode("NL 1", "first.example.com"),
		sampleNode("DE 1", "second.example.com"),
	})
	if err != nil {
		t.Fatalf("Mihomo returned error: %v", err)
	}
	doc := parseMihomo(t, body)

	if len(doc.Groups) != 2 {
		t.Fatalf("got %d groups, want the live and probe selectors", len(doc.Groups))
	}
	group := doc.Groups[0]
	if group.Name != MihomoGroup || group.Type != "select" {
		t.Errorf("group = %q/%q, want %q/select", group.Name, group.Type, MihomoGroup)
	}
	// DIRECT первым: пока хост-маршрут жив, повтор через ноду не нужен, а
	// порядок здесь — порядок выбора при первом запуске.
	want := []string{"DIRECT", "NL 1", "DE 1"}
	if len(group.Proxies) != len(want) {
		t.Fatalf("group = %v, want %v", group.Proxies, want)
	}
	for i := range want {
		if group.Proxies[i] != want[i] {
			t.Fatalf("group = %v, want %v", group.Proxies, want)
		}
	}
}

func TestMihomoHasNoURLTestGroup(t *testing.T) {
	body, err := Mihomo([]model.Node{sampleNode("NL 1", "first.example.com")})
	if err != nil {
		t.Fatalf("Mihomo returned error: %v", err)
	}
	for _, group := range parseMihomo(t, body).Groups {
		// url-test сам переключает узел по задержке и спорил бы с тем, кто
		// переключает по отказу: повтор уехал бы обратно в середине.
		if group.Type == "url-test" {
			t.Fatalf("group %q is url-test; the exit is switched by the gateway", group.Name)
		}
	}
}

func TestMihomoRenamesNodeCalledLikeTheGroup(t *testing.T) {
	nodes := []model.Node{
		sampleNode(MihomoGroup, "first.example.com"),
		sampleNode("DIRECT", "second.example.com"),
	}
	body, err := Mihomo(nodes)
	if err != nil {
		t.Fatalf("Mihomo returned error: %v", err)
	}
	doc := parseMihomo(t, body)

	if len(doc.Proxies) != 2 {
		t.Fatalf("got %d proxies, want 2", len(doc.Proxies))
	}
	for _, p := range doc.Proxies {
		// Узел с именем группы делает конфиг циклом, узел с именем DIRECT
		// отменяет прямой выход — оба имени уже заняты профилем.
		if p.Name == MihomoGroup || p.Name == "DIRECT" {
			t.Fatalf("proxy %q took a name the profile needs", p.Name)
		}
	}
}

func TestMihomoWithoutNodesKeepsTheGroupUsable(t *testing.T) {
	body, err := Mihomo(nil)
	if err != nil {
		t.Fatalf("Mihomo returned error: %v", err)
	}
	doc := parseMihomo(t, body)
	if len(doc.Proxies) != 0 {
		t.Fatalf("got %d proxies, want none", len(doc.Proxies))
	}
	if len(doc.Groups) != 2 {
		t.Fatalf("group = %+v, want the live and probe selectors", doc.Groups)
	}
	for _, group := range doc.Groups {
		if len(group.Proxies) != 1 || group.Proxies[0] != "DIRECT" {
			t.Fatalf("group %q = %+v, want a single DIRECT member", group.Name, group)
		}
	}
	if len(doc.Listeners) != 1 {
		t.Fatalf("listeners = %+v, want the probe listener", doc.Listeners)
	}
	l := doc.Listeners[0]
	if l.Name != MihomoProbeListener || l.Type != "mixed" || l.Port != MihomoProbePort || l.Listen != "127.0.0.1" || l.Proxy != MihomoProbeGroup {
		t.Fatalf("listener = %+v, want %s on %d -> %s", l, MihomoProbeListener, MihomoProbePort, MihomoProbeGroup)
	}
}

// TestMihomoForgetsTheSelectedNodeBetweenRuns — подписка обновляется целиком, и
// выбранный вчера узел сегодня может отсутствовать. Ядро, помнящее выбор,
// поднимется с мёртвым узлом и остановит весь путь; поэтому выбор не
// сохраняется, а запуск начинается с первого члена группы.
func TestMihomoForgetsTheSelectedNodeBetweenRuns(t *testing.T) {
	body, err := Mihomo([]model.Node{sampleNode("NL 1", "first.example.com")})
	if err != nil {
		t.Fatalf("Mihomo returned error: %v", err)
	}
	var raw struct {
		Profile struct {
			StoreSelected *bool `yaml:"store-selected"`
		} `yaml:"profile"`
	}
	if err := yaml.Unmarshal(body, &raw); err != nil {
		t.Fatalf("generated core profile does not parse: %v", err)
	}
	if raw.Profile.StoreSelected == nil {
		t.Fatal("profile.store-selected is not written: the core would remember a node that the next refresh removes")
	}
	if *raw.Profile.StoreSelected {
		t.Fatal("profile.store-selected is true: the core would restore a stale node")
	}
}
