// Package components is the single table of everything an installation
// deploys. Each entry says where its chart comes from, when it is enabled,
// which values it starts from and which it derives from the Spec, its
// generated credentials, and when ArgoCD syncs it. The values files, the
// ApplicationSet and the bootstrap sync order are all produced from this
// table, so adding or bumping a component is one edit here.
package components

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/BudEcosystem/budctl/defaults"
	"github.com/BudEcosystem/budctl/install/spec"
	"gopkg.in/yaml.v3"
)

// base holds the shared layers every environment starts from, ported verbatim
// from bud-runtime's infra/values, as the reference template
// (example-bud-foundry-config) carries them.
//
//go:embed base
var base embed.FS

// Source is where ArgoCD fetches a component from: a Helm chart, or a path
// inside a Git repository holding a chart or, with Manifests, plain manifests
// or a kustomization that take no values.
type Source struct {
	RepoURL string
	Chart   string
	Version string

	GitRepoURL  string
	GitRevision string
	GitPath     string
	Manifests   bool
}

type Component struct {
	Name      string
	Namespace string
	// ReleaseName is the Helm release, when it is not Name. Operators that
	// split out of a Bud chart keep that chart's release, so their objects
	// keep their names.
	ReleaseName string
	Source      Source
	// ChartValueFiles live inside the chart itself (e.g. example.minimal.yaml).
	// ArgoCD resolves them, so they are referenced, never merged by budctl.
	ChartValueFiles []string
	// Enabled reports whether the installation includes this component. Nil
	// means always.
	Enabled func(spec.Spec) bool
	// BaseFiles names the shared layers under base/<name>/, merged in order.
	BaseFiles func(spec.Spec) []string
	// Values derives the environment's own values from the Spec.
	Values func(spec.Spec) map[string]any
	// Secrets builds the values that are committed SOPS-encrypted.
	Secrets func(spec.Spec, spec.GeneratedSecrets) map[string]any
	// SyncWave orders the bootstrap's child syncs, lowest first.
	SyncWave int
	// TakesOver names the component whose chart deployed this one's objects
	// before the operators were split out. On an upgrade that component's
	// leftovers are pruned only once this one has synced, because pruning
	// first would delete what this one is about to adopt (CRDs, and with
	// them the data stores).
	TakesOver string
	// Stops lists Deployments of the pre-split layout that are scaled to
	// zero before this component syncs, because they cannot run next to
	// their replacement.
	Stops []Workload
	// StoresCRDsAs lists API groups whose installed CRDs are moved to one
	// storage version before this component syncs, because its chart drops
	// the older versions from them.
	StoresCRDsAs []CRDStorage
}

// CRDStorage is the storage version the CRDs of one API group must have.
type CRDStorage struct {
	Group   string
	Version string
}

// Workload names a Deployment.
type Workload struct {
	Namespace string
	Name      string
}

func files(names ...string) func(spec.Spec) []string {
	return func(spec.Spec) []string { return names }
}

// openShiftLayer is the file a component's OpenShift-only values live in.
const openShiftLayer = "values.openshift.yaml"

// onOpenShift returns names, followed by the OpenShift layer when the cluster
// is OpenShift.
func onOpenShift(names ...string) func(spec.Spec) []string {
	return func(s spec.Spec) []string {
		if !s.IsOpenShift {
			return names
		}
		return append(append([]string(nil), names...), openShiftLayer)
	}
}

const (
	budCharts      = "registry.bud.studio/charts"
	minimalExample = "example.minimal.yaml"
)

func injectsCA(s spec.Spec) bool { return s.TLS == spec.TLSSelfSigned || s.TLS == spec.TLSInternalCA }

func usesCertManager(s spec.Spec) bool {
	return s.TLS != spec.TLSExternal
}

// All is every component, in the order the ApplicationSet lists them.
//
// Each data store and cert-manager is an upstream operator chart plus a Bud
// *-resources chart holding only what Bud runs on it, as in bud-runtime's
// infra/appsets/addons.yaml. The resources Application keeps the old
// component's name and release, so its objects keep their names; the
// operator syncs first because the resources chart needs its CRDs. Where the
// operator kept the old name (cert-manager, kyverno, opensandbox), the
// resources are <name>-resources.
var All = []Component{
	{
		Name: "argocd", Namespace: defaults.ArgoCDNamespace,
		Source:    Source{RepoURL: budCharts, Chart: "argocd", Version: defaults.ArgoCDChartVersion},
		BaseFiles: files("values.budruntime.yaml"),
		Values:    argocdValues, Secrets: argocdSecrets,
		// After cert-manager: the ArgoCD Ingress carries tls-acme, so its
		// secret only exists once cert-manager issues it, and OpenShift
		// gives an Ingress without that secret no Route, which leaves the
		// Application Progressing. ArgoCD itself is already running from
		// the Helm bootstrap, so nothing earlier needs this child synced.
		SyncWave: 5,
	},
	{
		Name: "dapr", Namespace: "dapr-system",
		Source:    Source{RepoURL: "https://dapr.github.io/helm-charts", Chart: "dapr", Version: "1.19.1"},
		BaseFiles: files("values.yaml"),
		SyncWave:  6,
	},
	{
		Name: "strimzi-cluster-operator", Namespace: "kafka",
		TakesOver: "kafka",
		// NOTE: Strimzi 1.x stores v1 only and 1.4 drops v1beta2 from its
		// CRDs. The 0.51 operator of the pre-split kafka chart serves v1 and
		// still stores v1beta2, so the API server refuses the new CRDs until
		// the stored objects are moved. This is what Strimzi's crd-upgrade
		// tool does; Bud's Kafka resources set no field v1 removed, so they
		// need no conversion first.
		StoresCRDsAs: []CRDStorage{{Group: "kafka.strimzi.io", Version: "v1"}, {Group: "core.strimzi.io", Version: "v1"}},
		Source:       Source{RepoURL: "quay.io/strimzi-helm", Chart: "strimzi-kafka-operator", Version: "1.4.0"},
		BaseFiles:    files("values.budruntime.yaml"),
		SyncWave:     7,
	},
	{
		Name: "kafka", Namespace: "kafka",
		Source:          Source{RepoURL: budCharts, Chart: "strimzi-resources", Version: "0.2.2"},
		ChartValueFiles: []string{minimalExample},
		BaseFiles:       files("values.budruntime.yaml"),
		Secrets:         kafkaSecrets,
		SyncWave:        8,
	},
	{
		Name: "psmdb-operator", Namespace: "mongodb",
		TakesOver: "mongodb",
		Source:    Source{RepoURL: "https://percona.github.io/percona-helm-charts", Chart: "psmdb-operator", Version: "1.23.2"},
		BaseFiles: files("values.budruntime.yaml"),
		SyncWave:  9,
	},
	{
		Name: "mongodb", Namespace: "mongodb",
		Source:          Source{RepoURL: budCharts, Chart: "psmdb-resources", Version: "0.2.2"},
		ChartValueFiles: []string{minimalExample},
		BaseFiles:       files("values.budruntime.yaml"),
		Secrets:         mongodbSecrets,
		SyncWave:        10,
	},
	{
		Name: "cert-manager", Namespace: "cert-manager",
		Source:  Source{RepoURL: "quay.io/jetstack/charts", Chart: "cert-manager", Version: "1.21.3"},
		Enabled: usesCertManager,
		BaseFiles: func(s spec.Spec) []string {
			if s.TLS == spec.TLSSelfSigned {
				return []string{"values.budruntime.yaml", "values.selfsigned-ca.yaml"}
			}
			return []string{"values.budruntime.yaml"}
		},
		Values:   certManagerValues,
		SyncWave: 0,
	},
	{
		// NOTE: [AGENT]: The CA bundles Kyverno injects are trust-manager
		// Bundles, so it runs only where a private CA has to be trusted.
		Name: "trust-manager", Namespace: "cert-manager", ReleaseName: "cert-manager",
		TakesOver: "cert-manager",
		Source:    Source{RepoURL: "quay.io/jetstack/charts", Chart: "trust-manager", Version: "0.26.0"},
		Enabled:   injectsCA,
		BaseFiles: files("values.budruntime.yaml"),
		SyncWave:  1,
	},
	{
		Name: "cert-manager-resources", Namespace: "cert-manager", ReleaseName: "cert-manager",
		TakesOver: "cert-manager",
		Source:    Source{RepoURL: budCharts, Chart: "cert-manager-resources", Version: "0.2.0"},
		Enabled:   usesCertManager,
		BaseFiles: func(s spec.Spec) []string {
			if s.TLS == spec.TLSSelfSigned {
				return []string{"values.budruntime.yaml", "values.selfsigned-ca.yaml"}
			}
			return []string{"values.budruntime.yaml"}
		},
		Values: certManagerResourcesValues, Secrets: certManagerSecrets,
		SyncWave: 2,
	},
	{
		Name: "kyverno", Namespace: "kyverno",
		Source:    Source{RepoURL: "https://kyverno.github.io/kyverno", Chart: "kyverno", Version: "3.8.2"},
		Enabled:   injectsCA,
		BaseFiles: files("values.yaml", "values.budruntime.yaml"),
		SyncWave:  3,
	},
	{
		Name: "kyverno-resources", Namespace: "kyverno", ReleaseName: "kyverno",
		TakesOver: "kyverno",
		Source:    Source{RepoURL: budCharts, Chart: "kyverno-resources", Version: "0.1.0"},
		Enabled:   injectsCA,
		BaseFiles: files("values.inject-ca.yaml"),
		SyncWave:  4,
	},
	{
		Name: "clickhouse-operator", Namespace: "clickhouse",
		TakesOver: "clickhouse",
		// NOTE: the Altinity operator has no leader election, so the one the
		// pre-split clickhouse chart installed must not reconcile next to
		// this one. It is pruned with the rest of that chart's leftovers.
		Stops:     []Workload{{Namespace: "clickhouse", Name: "clickhouse-altinity-clickhouse-operator"}},
		Source:    Source{RepoURL: "https://docs.altinity.com/clickhouse-operator", Chart: "altinity-clickhouse-operator", Version: "0.28.0"},
		BaseFiles: files("values.budruntime.yaml"),
		SyncWave:  11,
	},
	{
		Name: "clickhouse", Namespace: "clickhouse",
		Source:          Source{RepoURL: budCharts, Chart: "clickhouse-resources", Version: "0.2.1"},
		ChartValueFiles: []string{minimalExample},
		BaseFiles:       files("values.budruntime.yaml"),
		Secrets:         clickhouseSecrets,
		SyncWave:        12,
	},
	{
		// NOTE: [AGENT]: Release postgres, as in bud-dev: the operator's
		// object names and Deployment selector stay what the pre-split
		// postgres chart created, so an upgrade adopts it in place. The
		// barman-cloud plugin is left out: budctl enables no backups.
		Name: "cnpg-system", Namespace: "postgres", ReleaseName: "postgres",
		TakesOver: "postgres",
		Source:    Source{RepoURL: "https://cloudnative-pg.github.io/charts", Chart: "cloudnative-pg", Version: "0.30.0"},
		BaseFiles: onOpenShift("values.budruntime.yaml"),
		SyncWave:  13,
	},
	{
		Name: "postgres", Namespace: "postgres",
		Source:          Source{RepoURL: budCharts, Chart: "cnpg-resources", Version: "0.2.1"},
		ChartValueFiles: []string{minimalExample},
		BaseFiles:       files("values.budruntime.yaml", "values.minimal.budruntime.yaml"),
		Secrets:         postgresSecrets,
		SyncWave:        14,
	},
	{
		Name: "seaweedfs-operator", Namespace: "seaweedfs",
		TakesOver: "seaweedfs",
		Source:    Source{RepoURL: "https://seaweedfs.github.io/seaweedfs-operator", Chart: "seaweedfs-operator", Version: "0.2.2"},
		BaseFiles: files("values.budruntime.yaml"),
		Values:    seaweedOperatorValues,
		SyncWave:  15,
	},
	{
		Name: "seaweedfs", Namespace: "seaweedfs",
		Source:          Source{RepoURL: budCharts, Chart: "seaweedfs-resources", Version: "0.2.2"},
		ChartValueFiles: []string{minimalExample},
		BaseFiles:       files("values.budruntime.yaml"),
		Values:          seaweedValues, Secrets: seaweedSecrets,
		SyncWave: 16,
	},
	{
		Name: "valkey", Namespace: "valkey",
		Source:    Source{RepoURL: "registry-1.docker.io/cloudpirates", Chart: "valkey", Version: "0.26.1"},
		BaseFiles: onOpenShift("values.yaml", "values.minimal.yaml", "values.budruntime.yaml"),
		Secrets:   valkeySecrets,
		SyncWave:  17,
	},
	{
		// NOTE: [AGENT]: The keycloak chart no longer bundles its operator:
		// upstream ships it as a kustomization pinned to namespace keycloak.
		Name: "keycloak-operator", Namespace: "keycloak",
		TakesOver: "keycloak",
		Source: Source{
			GitRepoURL: "https://github.com/keycloak/keycloak-k8s-resources.git", GitRevision: "26.8.2",
			GitPath: "kubernetes", Manifests: true,
		},
		SyncWave: 18,
	},
	{
		Name: "keycloak", Namespace: "keycloak",
		Source:    Source{RepoURL: budCharts, Chart: "keycloak", Version: "0.5.0"},
		BaseFiles: files("values.budruntime.yaml"),
		Values:    keycloakValues, Secrets: keycloakSecrets,
		SyncWave: 19,
	},
	{
		// NOTE: [AGENT]: OpenSandbox publishes its chart only as a GitHub
		// release asset, which ArgoCD cannot install, so it comes from the
		// release tag; its subcharts are file:// siblings there.
		//
		// WARN: the release stays opensandbox, what the pre-split chart was
		// installed as. bud-dev uses opensandbox-system, but the release is
		// in the Deployments' selectors, which are immutable: under another
		// name an upgrade cannot apply them.
		Name: "opensandbox", Namespace: "opensandbox-system",
		Source: Source{
			GitRepoURL: "https://github.com/opensandbox-group/OpenSandbox.git", GitRevision: "helm/opensandbox/0.2.2",
			GitPath: "kubernetes/charts/opensandbox",
		},
		BaseFiles: onOpenShift("values.budruntime.yaml", "values.minimal.yaml"),
		Secrets:   openSandboxSecrets,
		SyncWave:  21,
	},
	{
		// NOTE: [AGENT]: Before opensandbox: it owns the opensandbox namespace
		// the sandboxes run in and the registry pull Secrets.
		Name: "opensandbox-resources", Namespace: "opensandbox-system", ReleaseName: "opensandbox",
		TakesOver: "opensandbox",
		Source:    Source{RepoURL: budCharts, Chart: "opensandbox-resources", Version: "0.1.0"},
		Secrets:   openSandboxResourcesSecrets,
		SyncWave:  20,
	},
	{
		Name: "bud", Namespace: "bud",
		Source:          Source{RepoURL: budCharts, Chart: "bud", Version: "1.5.1"},
		ChartValueFiles: []string{minimalExample},
		Values:          budValues, Secrets: budSecrets,
		SyncWave: 22,
	},
	{
		Name: "bud-studio", Namespace: "bud-studio",
		Source:  Source{RepoURL: budCharts, Chart: "budagent", Version: "0.3.6"},
		Enabled: func(s spec.Spec) bool { return s.BudStudio },
		Values:  budStudioValues, Secrets: budStudioSecrets,
		SyncWave: 23,
	},
}

// Release is the Helm release name ArgoCD renders c under.
func (c Component) Release() string {
	if c.ReleaseName != "" {
		return c.ReleaseName
	}
	return c.Name
}

// IsEnabled reports whether the installation described by s includes c: its
// condition holds, and the operator did not skip it.
func (c Component) IsEnabled(s spec.Spec) bool {
	for _, skipped := range s.SkipComponents {
		if skipped == c.Name {
			return false
		}
	}
	return c.Enabled == nil || c.Enabled(s)
}

// Base merges the component's shared layers for s, in order.
func (c Component) Base(s spec.Spec) (map[string]any, error) {
	out := map[string]any{}
	if c.BaseFiles == nil {
		return out, nil
	}
	for _, name := range c.BaseFiles(s) {
		body, err := base.ReadFile(path.Join("base", c.Name, name))
		if err != nil {
			return nil, fmt.Errorf("%s base layer %s: %w", c.Name, name, err)
		}
		layer := map[string]any{}
		if err := yaml.Unmarshal(body, &layer); err != nil {
			return nil, fmt.Errorf("%s base layer %s: %w", c.Name, name, err)
		}
		out = Merge(out, layer)
	}
	return out, nil
}

// Enabled returns the components the installation described by s includes,
// in table order.
func Enabled(s spec.Spec) []Component {
	var out []Component
	for _, c := range All {
		if c.IsEnabled(s) {
			out = append(out, c)
		}
	}
	return out
}

// BySyncWave returns cs ordered for the bootstrap's sequential child syncs.
func BySyncWave(cs []Component) []Component {
	out := append([]Component(nil), cs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].SyncWave < out[j].SyncWave })
	return out
}

// Lookup finds a component by name.
func Lookup(name string) (Component, bool) {
	for _, c := range All {
		if c.Name == name {
			return c, true
		}
	}
	return Component{}, false
}

// Names lists every component name, sorted, for error messages.
func Names() []string {
	out := make([]string, len(All))
	for i, c := range All {
		out[i] = c.Name
	}
	sort.Strings(out)
	return out
}

// Merge layers over onto base the way Helm layers values files: maps merge
// key by key, anything else (lists included) is replaced, and an explicit null
// is kept so it still removes the chart's default. Neither input is modified.
func Merge(base, over map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for key, value := range base {
		out[key] = value
	}
	for key, value := range over {
		if nested, ok := value.(map[string]any); ok {
			if current, ok := out[key].(map[string]any); ok {
				out[key] = Merge(current, nested)
				continue
			}
		}
		out[key] = value
	}
	return out
}

// Layers returns every embedded shared layer by its path,
// values/<component>/<file>, with its content.
func Layers() (map[string][]byte, error) {
	out := map[string][]byte{}
	err := fs.WalkDir(base, "base", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := base.ReadFile(p)
		if err != nil {
			return err
		}
		out["values/"+strings.TrimPrefix(p, "base/")] = body
		return nil
	})
	return out, err
}

// BudServices are the services of the bud chart that can be turned off, the
// keys under its microservices value that carry an enabled switch.
//
// WARN: this follows the pinned bud chart; update it when a bump adds or
// removes a service.
var BudServices = []string{
	"askbud", "budadmin", "budapp", "budcache", "budcluster", "budcodeinterpreter",
	"budcustomer", "buddoc", "budeval", "budevent", "budgateway", "budmetrics",
	"budmodel", "budnotify", "budpipeline", "budplayground", "budprompt",
	"budsentinel", "budsim", "mcpgateway", "semanticRouter", "waav", "waavFront",
}

// DisabledBudServices lists the bud services the given bud values turn off,
// sorted, however they were set.
func DisabledBudServices(budValues map[string]any) []string {
	services, _ := budValues["microservices"].(map[string]any)
	var out []string
	for name, value := range services {
		service, _ := value.(map[string]any)
		if enabled, ok := service["enabled"].(bool); ok && !enabled {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
