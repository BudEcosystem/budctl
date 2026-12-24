package k8s

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

var crdGVR = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}

// MigrateCRDStorage moves every installed CRD of an API group to one storage
// version: the version is made the stored one, each object is written back so
// it is stored in it, and the CRD's storedVersions is cut down to it. An
// operator release that drops an older version from its CRDs cannot be
// applied before this, because the API server refuses a CRD that no longer
// lists a version objects may still be stored in.
//
// Field managers recorded under another version are moved to version as
// well: once that version is gone, a server-side apply to such an object
// fails, because the API server can no longer read what the manager owns.
//
// It returns the CRDs it changed, or whose objects it changed. A CRD already
// stored only in version, with no such field manager left, is not touched, so
// this is safe to repeat; one that does not serve version is an error, since
// nothing can be migrated to it.
func (k *Client) MigrateCRDStorage(ctx context.Context, group, version string) ([]string, error) {
	crds, err := k.Dynamic.Resource(crdGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list CustomResourceDefinitions: %w", err)
	}
	var migrated []string
	for i := range crds.Items {
		crd := &crds.Items[i]
		if g, _, _ := unstructured.NestedString(crd.Object, "spec", "group"); g != group {
			continue
		}
		changed, err := k.migrateCRD(ctx, crd, version)
		if err != nil {
			return migrated, fmt.Errorf("move %s to storage version %s: %w", crd.GetName(), version, err)
		}
		if changed {
			migrated = append(migrated, crd.GetName())
		}
	}
	return migrated, nil
}

func (k *Client) migrateCRD(ctx context.Context, crd *unstructured.Unstructured, version string) (bool, error) {
	crds := k.Dynamic.Resource(crdGVR)
	stored, _, _ := unstructured.NestedStringSlice(crd.Object, "status", "storedVersions")
	migrate := len(stored) != 1 || stored[0] != version
	versions, _, _ := unstructured.NestedSlice(crd.Object, "spec", "versions")
	served, changed := false, false
	for _, item := range versions {
		v, ok := item.(map[string]any)
		if !ok {
			continue
		}
		wanted := v["name"] == version
		if wanted {
			served, _ = v["served"].(bool)
		}
		if storage, _ := v["storage"].(bool); storage != wanted {
			v["storage"] = wanted
			changed = true
		}
	}
	if !served {
		return false, fmt.Errorf("the installed CRD does not serve %s; upgrade to a release that does first", version)
	}
	if migrate && changed {
		if err := unstructured.SetNestedSlice(crd.Object, versions, "spec", "versions"); err != nil {
			return false, err
		}
		updated, err := crds.Update(ctx, crd, metav1.UpdateOptions{})
		if err != nil {
			return false, fmt.Errorf("set the storage version: %w", err)
		}
		crd = updated
	}

	plural, _, _ := unstructured.NestedString(crd.Object, "spec", "names", "plural")
	group, _, _ := unstructured.NestedString(crd.Object, "spec", "group")
	objects := k.Dynamic.Resource(schema.GroupVersionResource{Group: group, Version: version, Resource: plural})
	list, err := objects.List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, fmt.Errorf("list %s: %w", plural, err)
	}
	touched := migrate
	for i := range list.Items {
		stale := moveFieldManagers(&list.Items[i], group+"/"+version)
		if !migrate && !stale {
			continue
		}
		if err := rewrite(ctx, objects, &list.Items[i], group+"/"+version); err != nil {
			return false, err
		}
		touched = true
	}
	if !migrate {
		return touched, nil
	}

	// NOTE: only now is nothing stored in an older version. storedVersions
	// is status, so it is written through the status subresource.
	for attempt := 0; ; attempt++ {
		current, err := crds.Get(ctx, crd.GetName(), metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		if err := unstructured.SetNestedStringSlice(current.Object, []string{version}, "status", "storedVersions"); err != nil {
			return false, err
		}
		_, err = crds.UpdateStatus(ctx, current, metav1.UpdateOptions{})
		if err == nil {
			return true, nil
		}
		if !apierrors.IsConflict(err) || attempt == 5 {
			return false, fmt.Errorf("record the stored version: %w", err)
		}
	}
}

// moveFieldManagers points every field manager entry of object at
// apiVersion, and reports whether one pointed elsewhere.
func moveFieldManagers(object *unstructured.Unstructured, apiVersion string) bool {
	managed := object.GetManagedFields()
	stale := false
	for i := range managed {
		if managed[i].APIVersion != apiVersion {
			managed[i].APIVersion = apiVersion
			stale = true
		}
	}
	if stale {
		object.SetManagedFields(managed)
	}
	return stale
}

// rewrite writes an object back, which makes the API server store it in the
// CRD's current storage version and keep the field managers it was given. An object changed meanwhile is
// read again; one deleted meanwhile needs nothing.
func rewrite(ctx context.Context, objects dynamic.NamespaceableResourceInterface, object *unstructured.Unstructured, apiVersion string) error {
	resource := objects.Namespace(object.GetNamespace())
	for attempt := 0; ; attempt++ {
		_, err := resource.Update(ctx, object, metav1.UpdateOptions{})
		if err == nil || apierrors.IsNotFound(err) {
			return nil
		}
		if !apierrors.IsConflict(err) || attempt == 5 {
			return fmt.Errorf("rewrite %s %s/%s: %w", object.GetKind(), object.GetNamespace(), object.GetName(), err)
		}
		object, err = resource.Get(ctx, object.GetName(), metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		moveFieldManagers(object, apiVersion)
	}
}
