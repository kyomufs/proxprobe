//go:build linux

package probe

import (
	"os"
	"strconv"
	"strings"
)

// routeFile — таблица маршрутов ядра.
//
// Читается /proc/net/route, а не netlink: нужен только default, а ради одной
// строки подключать netlink-сессию с разбором ответов незачем.
const routeFile = "/proc/net/route"

// DefaultInterface возвращает интерфейс default-маршрута — тот, через
// который машина выходит в сеть напрямую.
//
// Под TUN-клиентом default в main-таблице остаётся физическим: клиент правит
// policy routing, и его маршруты видны только в своей таблице. Именно это и
// нужно — привязать ядро к каналу провайдера, а не к чужому туннелю.
// Пустая строка — маршрут не найден или файл недоступен.
func DefaultInterface() string {
	body, err := os.ReadFile(routeFile)
	if err != nil {
		return ""
	}
	return parseDefaultInterface(body)
}

// parseDefaultInterface выбирает интерфейс маршрута по умолчанию.
//
// Формат строки: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
// Destination и Mask в hex, от младшего байта вперёд; default — нули в обоих.
// Из нескольких default берётся маршрут с наименьшей метрикой: у TUN-клиента
// свой default в main-таблице тоже бывает, и он проигрывает по метрике.
func parseDefaultInterface(body []byte) string {
	best := ""
	bestMetric := 0
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[0] == "Iface" {
			continue
		}
		if fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			continue
		}
		if best == "" || metric < bestMetric {
			best = fields[0]
			bestMetric = metric
		}
	}
	return best
}
