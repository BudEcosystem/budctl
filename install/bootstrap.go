package install

import (
	"context"
	"fmt"
	"strings"

	"github.com/BudEcosystem/budctl/defaults"
	"github.com/BudEcosystem/budctl/install/appset"
	"github.com/BudEcosystem/budctl/install/components"
	"github.com/BudEcosystem/budctl/install/spec"
	"github.com/BudEcosystem/budctl/internal/helm"
	"github.com/BudEcosystem/budctl/internal/oci"
	"github.com/BudEcosystem/budctl/k8s"
)

// bootstrap installs ArgoCD, applies the root Application, and asks ArgoCD to
// sync the ApplicationSet. Unless NoSync is set it then syncs each child in
// the component table's wave order instead of racing every Application at
// once.
func (i *Installer) bootstrap(ctx context.Context, p *Plan) error {
	step := func(message string) { i.observer().Step(PhaseBootstrap, message) }
	s := p.Spec
	credential := oci.Credential{Username: s.RegistryUser, Password: s.RegistryPassword}
	values := p.Bundle.BootstrapValues
	step("installing or upgrading ArgoCD (CRDs first on a fresh cluster)")
	if err := helm.New().InstallOrUpgradeOCIStaged(ctx, i.Client, defaults.ArgoCDChartRef, defaults.ArgoCDChartVersion,
		"argocd", defaults.ArgoCDNamespace, values, argoFirstInstallValues(values), credential, defaults.ArgoCDInstallTimeout); err != nil {
		return err
	}
	return i.applyRoot(ctx, p)
}

// applyRoot applies the root Application, syncs it so ArgoCD creates the
// ApplicationSet, then, unless NoSync is set, syncs each child.
func (i *Installer) applyRoot(ctx context.Context, p *Plan) error {
	step := func(message string) { i.observer().Step(PhaseBootstrap, message) }
	s := p.Spec
	if err := i.Client.ApplyApplication(ctx, p.Bundle.RootApplication); err != nil {
		return err
	}
	step("syncing the root Application and the ApplicationSet")
	if err := i.Client.SyncArgoApplication(ctx, defaults.ArgoCDNamespace, appset.RootName, defaults.RootSyncTimeout); err != nil {
		return fmt.Errorf("sync %s Application: %w", appset.RootName, err)
	}
	if i.Params.NoSync {
		return nil
	}
	enabled := components.BySyncWave(components.Enabled(s))
	for _, c := range enabled {
		for _, w := range c.Stops {
			stopped, err := i.Client.ScaleDeployment(ctx, w.Namespace, w.Name, 0)
			if err != nil {
				return err
			}
			if stopped {
				step(fmt.Sprintf("stopping %s/%s, which %s replaces", w.Namespace, w.Name, c.Name))
			}
		}
		for _, storage := range c.StoresCRDsAs {
			migrated, err := i.Client.MigrateCRDStorage(ctx, storage.Group, storage.Version)
			if err != nil {
				return fmt.Errorf("prepare %s: %w", c.Name, err)
			}
			if len(migrated) > 0 {
				step(fmt.Sprintf("moved %d %s CRDs and their objects to version %s, which %s requires", len(migrated), storage.Group, storage.Version, c.Name))
			}
		}
		name := s.Environment + "-" + c.Name
		step("syncing " + name)
		// NOTE: no pruning yet. On an upgrade a component can still track
		// objects that a later one takes over, and it stays out of sync on
		// them until pruneLeftovers.
		err := i.Client.SyncArgoApplicationWith(ctx, defaults.ArgoCDNamespace, name, defaults.ChildSyncTimeout, k8s.SyncOptions{AllowPrunePending: true})
		if err != nil {
			return fmt.Errorf("sync %s: %w", name, err)
		}
	}
	return i.pruneLeftovers(ctx, s, enabled)
}

// neverPruned are the kinds budctl does not delete by itself, whatever
// ArgoCD reports: deleting one takes every object it holds along.
var neverPruned = map[string]bool{
	"CustomResourceDefinition": true,
	"Namespace":                true,
	"PersistentVolumeClaim":    true,
}

// pruneLeftovers deletes what each component deployed under an earlier
// release and no longer renders, once every component has synced. It is what
// turns the pre-split charts into the split ones: the operator a chart used
// to bundle has by now been adopted, or replaced, by its own component.
func (i *Installer) pruneLeftovers(ctx context.Context, s spec.Spec, enabled []components.Component) error {
	step := func(message string) { i.observer().Step(PhaseBootstrap, message) }
	for _, c := range enabled {
		name := s.Environment + "-" + c.Name
		pending, _, err := i.Client.PrunePending(ctx, defaults.ArgoCDNamespace, name)
		if err != nil {
			return fmt.Errorf("read what %s no longer deploys: %w", name, err)
		}
		if len(pending) == 0 {
			continue
		}
		if skipped := skippedSuccessors(s, c); len(skipped) > 0 {
			step(fmt.Sprintf("leaving %s of %s in place: %s would take some of them over and was skipped",
				count(len(pending)), name, strings.Join(skipped, ", ")))
			continue
		}
		var prune, kept []k8s.AppResource
		for _, r := range pending {
			if neverPruned[r.Kind] {
				kept = append(kept, r)
			} else {
				prune = append(prune, r)
			}
		}
		if len(kept) > 0 {
			step(fmt.Sprintf("%s no longer deploys %s; budctl never deletes these, remove them by hand if they are not needed", name, list(kept)))
		}
		if len(prune) == 0 {
			continue
		}
		if i.Params.NoPrune {
			step(fmt.Sprintf("%s no longer deploys %s; left in place (--no-prune)", name, list(prune)))
			continue
		}
		step(fmt.Sprintf("pruning %s %s no longer deploys: %s", count(len(prune)), name, list(prune)))
		err = i.Client.SyncArgoApplicationWith(ctx, defaults.ArgoCDNamespace, name, defaults.ChildSyncTimeout,
			k8s.SyncOptions{Prune: true, Resources: prune, AllowPrunePending: len(kept) > 0})
		if err != nil {
			return fmt.Errorf("prune %s: %w", name, err)
		}
	}
	return nil
}

// skippedSuccessors names the components that take objects over from c and
// that this installation would include had the operator not skipped them.
func skippedSuccessors(s spec.Spec, c components.Component) []string {
	var out []string
	for _, other := range components.All {
		if other.TakesOver != c.Name || other.IsEnabled(s) {
			continue
		}
		if other.Enabled == nil || other.Enabled(s) {
			out = append(out, other.Name)
		}
	}
	return out
}

func count(n int) string {
	if n == 1 {
		return "1 object"
	}
	return fmt.Sprintf("%d objects", n)
}

func list(resources []k8s.AppResource) string {
	names := make([]string, len(resources))
	for i, r := range resources {
		names[i] = r.String()
	}
	return strings.Join(names, ", ")
}

// The upstream argo-cd chart deliberately keeps upgradeable CRDs in templates.
// The Bud wrapper also renders AppProjects, so a fresh release must omit those
// custom resources until the first Helm pass has established their CRDs.
func argoFirstInstallValues(values map[string]any) map[string]any {
	initial := make(map[string]any, len(values))
	for key, value := range values {
		initial[key] = value
	}
	initial["projects"] = map[string]any{}
	return initial
}

// checkArgoCDRelease refuses an ArgoCD that was installed some other way under
// the same release name. Upgrading it to Bud's chart would replace an ArgoCD
// that is not budctl's to replace.
func (i *Installer) checkArgoCDRelease() error {
	chart, version, found, err := helm.New().ReleaseChart(i.Client, "argocd", defaults.ArgoCDNamespace)
	if err != nil {
		return fmt.Errorf("read the existing ArgoCD release: %w", err)
	}
	if found && chart != defaults.ArgoCDChartName {
		return fmt.Errorf("namespace %s already has an ArgoCD release from chart %s %s, not Bud's %s chart; budctl will not replace it. Uninstall it first (helm uninstall argocd -n %s), or pass --no-bootstrap to only push the configuration", defaults.ArgoCDNamespace, chart, version, defaults.ArgoCDChartName, defaults.ArgoCDNamespace)
	}
	return nil
}
