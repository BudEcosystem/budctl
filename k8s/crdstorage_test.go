package k8s

import (
	"context"
	"reflect"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func strimziCRD(stored string, versions ...map[string]any) *unstructured.Unstructured {
	list := make([]any, len(versions))
	for i, v := range versions {
		list[i] = v
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "kafkas.kafka.strimzi.io"},
		"spec": map[string]any{
			"group": "kafka.strimzi.io", "names": map[string]any{"plural": "kafkas"}, "versions": list,
		},
		"status": map[string]any{"storedVersions": []any{stored}},
	}}
}

func crdVersion(name string, storage bool) map[string]any {
	return map[string]any{"name": name, "served": true, "storage": storage}
}

func crdCluster(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		crdGVR: "CustomResourceDefinitionList",
		{Group: "kafka.strimzi.io", Version: "v1", Resource: "kafkas"}: "KafkaList",
	}, objects...)
}

// The pre-split Strimzi stores v1beta2 and serves v1. Before the 1.x chart
// can drop v1beta2, v1 becomes the storage version, every object is written
// back, and only then is v1beta2 taken off storedVersions.
func TestMigrateCRDStorageRewritesObjectsBeforeDroppingTheOldVersion(t *testing.T) {
	kafka := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kafka.strimzi.io/v1", "kind": "Kafka",
		"metadata": map[string]any{"name": "kafka", "namespace": "kafka"},
	}}
	dyn := crdCluster(strimziCRD("v1beta2", crdVersion("v1", false), crdVersion("v1beta2", true)), kafka)
	client := &Client{Dynamic: dyn}

	migrated, err := client.MigrateCRDStorage(context.Background(), "kafka.strimzi.io", "v1")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(migrated, []string{"kafkas.kafka.strimzi.io"}) {
		t.Fatalf("migrated %v", migrated)
	}
	var order []string
	for _, a := range dyn.Actions() {
		if update, ok := a.(k8stesting.UpdateAction); ok {
			order = append(order, strings.TrimSuffix(a.GetResource().Resource+"/"+a.GetSubresource(), "/"))
			_ = update
		}
	}
	if got := strings.Join(order, " "); got != "customresourcedefinitions kafkas customresourcedefinitions/status" {
		t.Fatalf("writes in order: %s", got)
	}
	crd, _ := dyn.Resource(crdGVR).Get(context.Background(), "kafkas.kafka.strimzi.io", metav1.GetOptions{})
	stored, _, _ := unstructured.NestedStringSlice(crd.Object, "status", "storedVersions")
	if !reflect.DeepEqual(stored, []string{"v1"}) {
		t.Fatalf("storedVersions %v", stored)
	}

	again, err := client.MigrateCRDStorage(context.Background(), "kafka.strimzi.io", "v1")
	if err != nil || len(again) != 0 {
		t.Fatalf("a second run changed %v (%v)", again, err)
	}
}

func TestMigrateCRDStorageNeedsTheVersionServed(t *testing.T) {
	client := &Client{Dynamic: crdCluster(strimziCRD("v1beta2", crdVersion("v1beta2", true)))}
	_, err := client.MigrateCRDStorage(context.Background(), "kafka.strimzi.io", "v1")
	if err == nil || !strings.Contains(err.Error(), "does not serve v1") {
		t.Fatalf("got %v", err)
	}
}

// The old operator's status writes are recorded under v1beta2. Once the CRD
// drops it, ArgoCD's server-side apply to that object fails, so the entry is
// moved even when the CRD itself is already stored as v1.
func TestMigrateCRDStorageMovesStaleFieldManagers(t *testing.T) {
	pool := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kafka.strimzi.io/v1", "kind": "Kafka",
		"metadata": map[string]any{
			"name": "kafka", "namespace": "kafka",
			"managedFields": []any{
				map[string]any{"manager": "argocd-controller", "operation": "Apply", "apiVersion": "kafka.strimzi.io/v1"},
				map[string]any{"manager": "strimzi-cluster-operator", "operation": "Update", "apiVersion": "kafka.strimzi.io/v1beta2", "subresource": "status"},
			},
		},
	}}
	dyn := crdCluster(strimziCRD("v1", crdVersion("v1", true)), pool)
	client := &Client{Dynamic: dyn}
	migrated, err := client.MigrateCRDStorage(context.Background(), "kafka.strimzi.io", "v1")
	if err != nil || len(migrated) != 1 {
		t.Fatalf("migrated %v (%v)", migrated, err)
	}
	gvr := schema.GroupVersionResource{Group: "kafka.strimzi.io", Version: "v1", Resource: "kafkas"}
	got, _ := dyn.Resource(gvr).Namespace("kafka").Get(context.Background(), "kafka", metav1.GetOptions{})
	for _, entry := range got.GetManagedFields() {
		if entry.APIVersion != "kafka.strimzi.io/v1" {
			t.Errorf("%s still manages fields as %s", entry.Manager, entry.APIVersion)
		}
	}
	if again, _ := client.MigrateCRDStorage(context.Background(), "kafka.strimzi.io", "v1"); len(again) != 0 {
		t.Fatalf("a second run changed %v", again)
	}
}
