package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/gorilla/mux"
)

func TestClientCannotSetItsScore(t *testing.T) {
	const address = "0x00000000000000000000000000000000000000d4"
	body := `{"name":"mallory","address":"` + address + `","score":1000}`
	t.Cleanup(func() { delete(users, common.HexToAddress(address)) })
	w := httptest.NewRecorder()
	subscribeHandler(w, httptest.NewRequest(http.MethodPost, "/subscribe", strings.NewReader(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d", w.Code)
	}
	if score := users[common.HexToAddress(address)].Score; score != 0 {
		t.Errorf("score = %d, want 0", score)
	}
}

func TestUndecryptableAnswerCostsPoints(t *testing.T) {
	const address = "0x00000000000000000000000000000000000000e5"
	user := &User{Address: common.HexToAddress(address)}
	users[user.Address] = user

	call := func(h http.HandlerFunc, id, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r = mux.SetURLVars(r, map[string]string{"address": address, "challengeID": id})
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}
	var challenge struct {
		ID string `json:"challenge_id"`
	}
	if err := json.NewDecoder(call(encryptChallengeHandler, "", "").Body).Decode(&challenge); err != nil {
		t.Fatal(err)
	}

	w := call(submitEncryptHandler, challenge.ID, `{"ciphertext":"00ff"}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
	if user.Score != -3 {
		t.Errorf("score = %d, want -3", user.Score)
	}
}
