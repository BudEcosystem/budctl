package install

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/BudEcosystem/budctl/install/components"
	"github.com/BudEcosystem/budctl/install/spec"
	"github.com/BudEcosystem/budctl/k8s"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestArgoFirstInstallValuesSuppressesProjectsWithoutChangingDesiredValues(t *testing.T) {
	desiredProjects := map[string]any{"kind-colima-kind": map[string]any{"description": "target"}}
	desired := map[string]any{
		"global":   map[string]any{"domain": "argocd.example.com"},
		"projects": desiredProjects,
	}
	initial := argoFirstInstallValues(desired)
	projects, ok := initial["projects"].(map[string]any)
	if !ok || len(projects) != 0 {
		t.Fatalf("first install projects = %#v, want an empty map", initial["projects"])
	}
	if len(desired["projects"].(map[string]any)) != 1 {
		t.Fatal("building first-install values mutated the desired projects")
	}
	if !reflect.DeepEqual(initial["global"], desired["global"]) {
		t.Fatal("unrelated ArgoCD values were not preserved")
	}
}

// upgradeCluster is an environment mid-upgrade: every enabled component has
// an Application, and the named ones still track objects they no longer
// render. It records the sync operations budctl requests.
func upgradeCluster(t *testing.T, s spec.Spec, pending map[string][]any) (*k8s.Client, *[]string) {
	t.Helper()
	var objects []runtime.Object
	for _, c := range components.Enabled(s) {
		app := argoObject("Application", s.Environment+"-"+c.Name, nil)
		app.Object["status"] = map[string]any{"resources": pending[c.Name]}
		objects = append(objects, app)
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		k8s.ApplicationGVR: "ApplicationList",
	}, objects...)
	var operations []string
	dyn.PrependReactor("patch", "applications", func(action k8stesting.Action) (bool, runtime.Object, error) {
		patch := action.(k8stesting.PatchAction)
		current, err := dyn.Tracker().Get(k8s.ApplicationGVR, "argocd", patch.GetName())
		if err != nil {
			return true, nil, err
		}
		app := current.(*unstructured.Unstructured).DeepCopy()
		var body map[string]any
		_ = json.Unmarshal(patch.GetPatch(), &body)
		// NOTE: a refresh is answered at once; a sync succeeds and leaves
		// the Application converged, as ArgoCD's controller would.
		if _, ok := body["operation"]; ok {
			operations = append(operations, patch.GetName()+" "+string(patch.GetPatch()))
			app.Object["status"] = map[string]any{
				"operationState": map[string]any{"phase": "Succeeded", "startedAt": fmt.Sprint(len(operations))},
				"sync":           map[string]any{"status": "Synced"},
				"health":         map[string]any{"status": "Healthy"},
			}
			_ = dyn.Tracker().Update(k8s.ApplicationGVR, app, "argocd")
		}
		return true, app, nil
	})
	clientset := k8sfake.NewSimpleClientset()
	return k8s.NewFakeClient(clientset, dyn, clientset.Discovery(), nil, nil), &operations
}

func stale(group, kind, namespace, name string) map[string]any {
	return map[string]any{"group": group, "kind": kind, "namespace": namespace, "name": name, "status": "OutOfSync", "requiresPruning": true}
}

type stepRecorder struct {
	nopObserver
	steps []string
}

func (r *stepRecorder) Step(_ Phase, message string) { r.steps = append(r.steps, message) }

// An upgrade from the pre-split charts: the old operator is pruned from the
// component that used to bundle it, a CRD never is, and a component whose
// successor was skipped is left alone, since pruning it would delete what the
// successor was going to adopt.
func TestPruneLeftoversAfterAnUpgrade(t *testing.T) {
	s := spec.Spec{Environment: "prod", TLS: spec.TLSSelfSigned, SkipComponents: []string{"opensandbox-resources"}}
	pending := map[string][]any{
		"kafka": {
			stale("apps", "Deployment", "kafka", "old-operator"),
			stale("apiextensions.k8s.io", "CustomResourceDefinition", "", "kafkas.kafka.strimzi.io"),
		},
		"opensandbox": {stale("", "Namespace", "", "opensandbox")},
	}
	client, operations := upgradeCluster(t, s, pending)
	recorder := &stepRecorder{}
	i := &Installer{Client: client, Observer: recorder}
	if err := i.pruneLeftovers(context.Background(), s, components.BySyncWave(components.Enabled(s))); err != nil {
		t.Fatal(err)
	}
	if len(*operations) != 1 {
		t.Fatalf("operations: %v", *operations)
	}
	op := (*operations)[0]
	if !strings.HasPrefix(op, "prod-kafka ") || !strings.Contains(op, `"prune":true`) || !strings.Contains(op, `"name":"old-operator"`) {
		t.Fatalf("prune operation: %s", op)
	}
	if strings.Contains(op, "CustomResourceDefinition") {
		t.Fatalf("a CRD was pruned: %s", op)
	}
	steps := strings.Join(recorder.steps, "\n")
	for _, want := range []string{
		"budctl never deletes these",
		"CustomResourceDefinition/kafkas.kafka.strimzi.io",
		"leaving 1 object of prod-opensandbox in place: opensandbox-resources",
	} {
		if !strings.Contains(steps, want) {
			t.Errorf("steps do not mention %q:\n%s", want, steps)
		}
	}
}

func TestNoPruneOnlyReportsLeftovers(t *testing.T) {
	s := spec.Spec{Environment: "prod", TLS: spec.TLSExternal}
	pending := map[string][]any{"mongodb": {stale("apps", "Deployment", "mongodb", "mongodb-psmdb-operator")}}
	client, operations := upgradeCluster(t, s, pending)
	recorder := &stepRecorder{}
	i := &Installer{Client: client, Observer: recorder, Params: Parameters{NoPrune: true}}
	if err := i.pruneLeftovers(context.Background(), s, components.BySyncWave(components.Enabled(s))); err != nil {
		t.Fatal(err)
	}
	if len(*operations) != 0 {
		t.Fatalf("--no-prune synced: %v", *operations)
	}
	if steps := strings.Join(recorder.steps, "\n"); !strings.Contains(steps, "Deployment/mongodb/mongodb-psmdb-operator; left in place (--no-prune)") {
		t.Fatalf("steps:\n%s", steps)
	}
}
