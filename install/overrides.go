package install

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/BudEcosystem/budctl/install/components"
	"gopkg.in/yaml.v3"
	"helm.sh/helm/v3/pkg/strvals"
)

// Overrides are the operator's per-component values as given on the command
// line. Every key starts with a component name, which routes it:
// keycloak.ingress.className=nginx sets ingress.className in keycloak's values.
type Overrides struct {
	// ValueFiles are component=path pairs (--values).
	ValueFiles   []string
	Values       []string // --set
	StringValues []string // --set-string
	FileValues   []string // --set-file
	JSONValues   []string // --set-json
	// SecretValues use --set syntax and land in the component's SOPS file.
	SecretValues []string // --set-secret
	// Env are extra environment variables for one Bud service, as
	// <service>.<NAME>=<value> (--env). The value is taken literally.
	Env []string
	// SecretEnv are like Env but land in bud's SOPS file (--env-secret).
	SecretEnv []string
	// DisabledServices are Bud services to leave out (--disable-service).
	DisabledServices []string
}

// Empty reports whether no override was given.
func (o Overrides) Empty() bool {
	return len(o.ValueFiles)+len(o.Values)+len(o.StringValues)+len(o.FileValues)+len(o.JSONValues)+len(o.SecretValues)+len(o.Env)+len(o.SecretEnv)+len(o.DisabledServices) == 0
}

// Resolve parses the overrides into per-component values and secrets.
// Precedence follows Helm: values files first, then --set-json, --set,
// --set-string and --set-file, each later one winning. --env comes last.
func (o Overrides) Resolve() (values, secrets map[string]map[string]any, err error) {
	merged := map[string]any{}
	for _, entry := range o.ValueFiles {
		name, path, ok := strings.Cut(entry, "=")
		if !ok || name == "" || path == "" {
			return nil, nil, fmt.Errorf("--values %q: expected <component>=<file>", entry)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("--values %s: %w", entry, err)
		}
		layer := map[string]any{}
		if err := yaml.Unmarshal(body, &layer); err != nil {
			return nil, nil, fmt.Errorf("--values %s: %w", entry, err)
		}
		merged = components.Merge(merged, map[string]any{name: layer})
	}
	for _, v := range o.JSONValues {
		if err := strvals.ParseJSON(v, merged); err != nil {
			return nil, nil, fmt.Errorf("--set-json %s: %w", v, err)
		}
	}
	for _, v := range o.Values {
		if err := strvals.ParseInto(v, merged); err != nil {
			return nil, nil, fmt.Errorf("--set %s: %w", v, err)
		}
	}
	for _, v := range o.StringValues {
		if err := strvals.ParseIntoString(v, merged); err != nil {
			return nil, nil, fmt.Errorf("--set-string %s: %w", v, err)
		}
	}
	for _, v := range o.FileValues {
		reader := func(rs []rune) (any, error) {
			body, err := os.ReadFile(string(rs))
			return string(body), err
		}
		if err := strvals.ParseIntoFile(v, merged, reader); err != nil {
			return nil, nil, fmt.Errorf("--set-file %s: %w", v, err)
		}
	}
	if err := setEnv(merged, o.Env, "--env", true); err != nil {
		return nil, nil, err
	}
	if err := disableServices(merged, o.DisabledServices); err != nil {
		return nil, nil, err
	}
	if values, err = route(merged, "--set"); err != nil {
		return nil, nil, err
	}

	secretMap := map[string]any{}
	for _, v := range o.SecretValues {
		if err := strvals.ParseInto(v, secretMap); err != nil {
			// The value is a secret: report the key only.
			key, _, _ := strings.Cut(v, "=")
			return nil, nil, fmt.Errorf("--set-secret %s: %w", key, err)
		}
	}
	if err := setEnv(secretMap, o.SecretEnv, "--env-secret", false); err != nil {
		return nil, nil, err
	}
	if secrets, err = route(secretMap, "--set-secret"); err != nil {
		return nil, nil, err
	}
	return values, secrets, nil
}

// envName is what a POSIX shell accepts as a variable name.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// setEnv puts each <service>.<NAME>=<value> entry at
// bud.microservices.<service>.env.<NAME>, the map bud's chart renders into
// that service's container env. global is bud's shared ConfigMap, which
// every service loads. echo is false for secrets, so errors name the key only.
func setEnv(tree map[string]any, entries []string, flag string, echo bool) error {
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		service, name, dotted := strings.Cut(key, ".")
		shown := key
		if echo {
			shown = entry
		}
		if !ok || !dotted || service == "" {
			return fmt.Errorf("%s %s: expected <service>.<NAME>=<value>, as in budapp.LOG_LEVEL=debug", flag, shown)
		}
		if !envName.MatchString(name) {
			return fmt.Errorf("%s %s: %q is not an environment variable name", flag, shown, name)
		}
		node := tree
		for _, step := range []string{"bud", "microservices", service, "env"} {
			next, isMap := node[step].(map[string]any)
			if !isMap {
				if node[step] != nil {
					return fmt.Errorf("%s %s: bud.microservices.%s.env is not a map", flag, shown, service)
				}
				next = map[string]any{}
				node[step] = next
			}
			node = next
		}
		node[name] = value
	}
	return nil
}

// disableServices sets bud.microservices.<service>.enabled to false for each
// named service, which makes bud's chart render nothing for it.
func disableServices(tree map[string]any, services []string) error {
	for _, service := range services {
		known := false
		for _, name := range components.BudServices {
			known = known || name == service
		}
		if !known {
			return fmt.Errorf("--disable-service %s: not a Bud service (services: %s)", service, strings.Join(components.BudServices, ", "))
		}
		node := tree
		for _, step := range []string{"bud", "microservices", service} {
			next, isMap := node[step].(map[string]any)
			if !isMap {
				if node[step] != nil {
					return fmt.Errorf("--disable-service %s: bud.microservices.%s is not a map", service, service)
				}
				next = map[string]any{}
				node[step] = next
			}
			node = next
		}
		node["enabled"] = false
	}
	return nil
}

// route splits a merged override tree by its top-level key, the component.
func route(tree map[string]any, flag string) (map[string]map[string]any, error) {
	if len(tree) == 0 {
		return nil, nil
	}
	out := map[string]map[string]any{}
	for name, value := range tree {
		if _, ok := components.Lookup(name); !ok {
			return nil, fmt.Errorf("%s: unknown component %q (components: %s)", flag, name, strings.Join(components.Names(), ", "))
		}
		m, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s %s: a key must name a component and then a value inside it, as in keycloak.ingress.className=nginx", flag, name)
		}
		out[name] = m
	}
	return out, nil
}
