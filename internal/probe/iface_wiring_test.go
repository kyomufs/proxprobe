package probe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestWriteMihomoConfigBindsInterface закрывает случай, из-за которого замер
// под чужим TUN получал мёртвые узлы при живых: без interface-name ядро
// уходит по policy routing в хостовый туннель, а не в канал провайдера.
func TestWriteMihomoConfigBindsInterface(t *testing.T) {
	cfg := Defaults()
	cfg.InterfaceName = "enp46s0"
	path := filepath.Join(t.TempDir(), "config.yaml")

	if _, _, err := writeMihomoConfig(path, duplicateNameNodes(), cfg); err != nil {
		t.Fatalf("writeMihomoConfig returned error: %v", err)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read generated config: %v", err)
	}
	var doc struct {
		InterfaceName string `yaml:"interface-name"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("generated config does not parse: %v", err)
	}
	if doc.InterfaceName != "enp46s0" {
		t.Fatalf("interface-name = %q, want enp46s0", doc.InterfaceName)
	}
}

// TestWriteMihomoConfigOmitsInterfaceWithoutTUN: без TUN привязка не нужна и
// не должна появляться в конфиге — иначе ядро пойдёт мимо маршрутов хоста.
func TestWriteMihomoConfigOmitsInterfaceWithoutTUN(t *testing.T) {
	cfg := Defaults()
	path := filepath.Join(t.TempDir(), "config.yaml")

	if _, _, err := writeMihomoConfig(path, duplicateNameNodes(), cfg); err != nil {
		t.Fatalf("writeMihomoConfig returned error: %v", err)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read generated config: %v", err)
	}
	if strings.Contains(string(body), "interface-name") {
		t.Fatal("interface-name present without a host TUN")
	}
}
