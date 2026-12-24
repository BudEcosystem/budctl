package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BudEcosystem/budctl/install/components"
)

func TestOverridesRouteByComponent(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "keycloak.yaml")
	if err := os.WriteFile(file, []byte("ingress:\n  className: from-file\n  host: file.example.com\nreplicas: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(cert, []byte("PEM"), 0o644); err != nil {
		t.Fatal(err)
	}
	values, secrets, err := Overrides{
		ValueFiles:   []string{"keycloak=" + file},
		Values:       []string{"keycloak.ingress.className=from-set", "bud.replicas=3"},
		StringValues: []string{"bud.tag=0123"},
		FileValues:   []string{"cert-manager.ca=" + cert},
		JSONValues:   []string{`valkey.resources={"limits":{"cpu":"1"}}`},
		SecretValues: []string{"bud.appApiToken=s3cret"},
	}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	ingress := values["keycloak"]["ingress"].(map[string]any)
	if ingress["className"] != "from-set" {
		t.Errorf("--set must win over --values: %v", ingress["className"])
	}
	if ingress["host"] != "file.example.com" {
		t.Error("--set replaced sibling keys from the values file")
	}
	if values["bud"]["replicas"] != int64(3) {
		t.Errorf("--set should parse numbers like Helm: %#v", values["bud"]["replicas"])
	}
	if values["bud"]["tag"] != "0123" {
		t.Errorf("--set-string should keep strings: %#v", values["bud"]["tag"])
	}
	if values["cert-manager"]["ca"] != "PEM" {
		t.Errorf("--set-file should read the file: %#v", values["cert-manager"]["ca"])
	}
	if _, ok := values["valkey"]["resources"].(map[string]any); !ok {
		t.Errorf("--set-json was not parsed: %#v", values["valkey"])
	}
	if secrets["bud"]["appApiToken"] != "s3cret" {
		t.Errorf("--set-secret was not routed to bud's secrets: %#v", secrets)
	}
	if _, leaked := values["bud"]["appApiToken"]; leaked {
		t.Error("a --set-secret value landed in the public values")
	}
}

func TestOverridesRejectUnknownComponentAndBareKeys(t *testing.T) {
	_, _, err := Overrides{Values: []string{"keycloack.x=1"}}.Resolve()
	if err == nil || !strings.Contains(err.Error(), "unknown component") || !strings.Contains(err.Error(), "keycloak") {
		t.Fatalf("misspelt component: %v", err)
	}
	_, _, err = Overrides{Values: []string{"bud=1"}}.Resolve()
	if err == nil || !strings.Contains(err.Error(), "as in keycloak.ingress.className") {
		t.Fatalf("a key with no path inside the component: %v", err)
	}
	_, _, err = Overrides{ValueFiles: []string{"just-a-file.yaml"}}.Resolve()
	if err == nil || !strings.Contains(err.Error(), "<component>=<file>") {
		t.Fatalf("--values without a component: %v", err)
	}
}

func TestSetSecretErrorsDoNotEchoTheValue(t *testing.T) {
	_, _, err := Overrides{SecretValues: []string{"bud.a[=super-secret-value"}}.Resolve()
	if err != nil && strings.Contains(err.Error(), "super-secret-value") {
		t.Fatalf("error echoes the secret: %v", err)
	}
}

func TestEnvLandsInTheBudServicesEnv(t *testing.T) {
	values, secrets, err := Overrides{
		Values:    []string{"bud.microservices.budapp.env.LOG_LEVEL=info"},
		Env:       []string{"budapp.LOG_LEVEL=debug", "budapp.URLS=a=b,c.d", "global.TZ=UTC"},
		SecretEnv: []string{"budcluster.API_TOKEN=s3cret"},
	}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	services := values["bud"]["microservices"].(map[string]any)
	budapp := services["budapp"].(map[string]any)["env"].(map[string]any)
	if budapp["LOG_LEVEL"] != "debug" {
		t.Errorf("--env must win over --set: %#v", budapp["LOG_LEVEL"])
	}
	if budapp["URLS"] != "a=b,c.d" {
		t.Errorf("--env must keep the value literally: %#v", budapp["URLS"])
	}
	if services["global"].(map[string]any)["env"].(map[string]any)["TZ"] != "UTC" {
		t.Errorf("--env global was not routed: %#v", services["global"])
	}
	secret := secrets["bud"]["microservices"].(map[string]any)["budcluster"].(map[string]any)["env"].(map[string]any)
	if secret["API_TOKEN"] != "s3cret" {
		t.Errorf("--env-secret was not routed to bud's secrets: %#v", secrets)
	}
	if _, leaked := services["budcluster"]; leaked {
		t.Error("an --env-secret value landed in the public values")
	}
}

func TestEnvRejectsMalformedEntriesWithoutEchoingSecrets(t *testing.T) {
	for _, entry := range []string{"LOG_LEVEL=debug", "budapp.LOG-LEVEL=debug", ".X=1", "budapp.X"} {
		if _, _, err := (Overrides{Env: []string{entry}}).Resolve(); err == nil {
			t.Errorf("--env %s was accepted", entry)
		}
	}
	_, _, err := Overrides{SecretEnv: []string{"budapp.BAD-NAME=super-secret-value"}}.Resolve()
	if err == nil || strings.Contains(err.Error(), "super-secret-value") {
		t.Fatalf("--env-secret error must name the key only: %v", err)
	}
}

func TestDisableServiceTurnsTheBudServiceOff(t *testing.T) {
	values, _, err := Overrides{
		Values:           []string{"bud.microservices.budsim.replicas=2"},
		DisabledServices: []string{"budsim", "askbud"},
	}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	services := values["bud"]["microservices"].(map[string]any)
	for _, name := range []string{"budsim", "askbud"} {
		if enabled, ok := services[name].(map[string]any)["enabled"].(bool); !ok || enabled {
			t.Errorf("%s is not turned off: %v", name, services[name])
		}
	}
	if services["budsim"].(map[string]any)["replicas"] == nil {
		t.Error("--disable-service dropped the service's other overrides")
	}
	if got := strings.Join(components.DisabledBudServices(values["bud"]), " "); got != "askbud budsim" {
		t.Errorf("disabled services: %q", got)
	}
}

func TestDisableServiceRejectsAnUnknownService(t *testing.T) {
	_, _, err := Overrides{DisabledServices: []string{"budsimm"}}.Resolve()
	if err == nil || !strings.Contains(err.Error(), "not a Bud service") || !strings.Contains(err.Error(), "budsim,") {
		t.Fatalf("got %v", err)
	}
}
