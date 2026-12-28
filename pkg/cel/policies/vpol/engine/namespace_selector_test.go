package engine

import (
	"context"
	"testing"

	policiesv1beta1 "github.com/kyverno/api/api/policies.kyverno.io/v1beta1"
	celengine "github.com/kyverno/kyverno/pkg/cel/engine"
	"github.com/kyverno/kyverno/pkg/cel/matching"
	"github.com/kyverno/kyverno/pkg/cel/policies/vpol/compiler"
	engineapi "github.com/kyverno/kyverno/pkg/engine/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestHandle_NamespaceSelectorFailsClosedWhenNamespaceMissing(t *testing.T) {
	policy := &policiesv1beta1.ValidatingPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "prod-only"},
		Spec: policiesv1beta1.ValidatingPolicySpec{
			MatchConstraints: &admissionregistrationv1.MatchResources{
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"env": "prod"},
				},
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionregistrationv1.RuleWithOperations{
						Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
						Rule: admissionregistrationv1.Rule{
							APIGroups:   []string{""},
							APIVersions: []string{"v1"},
							Resources:   []string{"pods"},
						},
					},
				}},
			},
			Validations: []admissionregistrationv1.Validation{{
				Expression: "false",
				Message:    "denied",
			}},
		},
	}

	provider, err := NewProvider(compiler.NewCompiler(), []policiesv1beta1.ValidatingPolicyLike{policy}, nil, celengine.ExceptionScopeAll)
	require.NoError(t, err)

	pod := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "web",
			"namespace": "prod",
		},
		"spec": map[string]any{
			"containers": []any{map[string]any{"name": "web", "image": "nginx"}},
		},
	}}
	req := celengine.Request(
		nil,
		schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"},
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"},
		"",
		"web",
		"prod",
		admissionv1.Create,
		authenticationv1.UserInfo{},
		pod,
		nil,
		false,
		nil,
	)

	firedRule := func(t *testing.T, resp celengine.EngineResponse) engineapi.RuleResponse {
		t.Helper()
		var fired []engineapi.RuleResponse
		for _, policy := range resp.Policies {
			fired = append(fired, policy.Rules...)
		}
		require.Len(t, fired, 1)
		return fired[0]
	}

	t.Run("loaded matching namespace denies", func(t *testing.T) {
		eng := NewEngine(provider, func(string) *corev1.Namespace {
			return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
				Name:   "prod",
				Labels: map[string]string{"env": "prod"},
			}}
		}, matching.NewMatcher())
		resp, err := eng.Handle(context.Background(), req, nil)
		require.NoError(t, err)
		rule := firedRule(t, resp)
		assert.Equal(t, engineapi.RuleStatusFail, rule.Status())
	})

	t.Run("missing namespace is a match error, not a skip", func(t *testing.T) {
		eng := NewEngine(provider, func(string) *corev1.Namespace { return nil }, matching.NewMatcher())
		resp, err := eng.Handle(context.Background(), req, nil)
		require.NoError(t, err)
		rule := firedRule(t, resp)
		assert.Equal(t, engineapi.RuleStatusError, rule.Status(), "a failed namespace lookup must not skip the policy")
		assert.Contains(t, rule.Message(), "could not be loaded")
	})
}
