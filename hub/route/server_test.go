package route

import (
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

func TestDebugRoutesRequireControllerSecret(t *testing.T) {
	handler := router(true, "fixture-secret", "", Cors{})
	for _, token := range []string{"", "Bearer wrong", "Bearer fixture-secret"} {
		request := httptest.NewRequest(http.MethodPut, "/debug/gc", nil)
		request.Header.Set("Authorization", token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := http.StatusUnauthorized
		if token == "Bearer fixture-secret" {
			want = http.StatusOK
		}
		if response.Code != want {
			t.Errorf("token=%q: status=%d, want %d", token, response.Code, want)
		}
	}
}
