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

func serveAs(h http.HandlerFunc, address, challengeID, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"address": address, "challengeID": challengeID})
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func TestSubmissionsAreTiedToUserAndType(t *testing.T) {
	const alice = "0x00000000000000000000000000000000000000a1"
	const bob = "0x00000000000000000000000000000000000000b2"
	const nobody = "0x00000000000000000000000000000000000000c3"
	for _, a := range []string{alice, bob} {
		users[common.HexToAddress(a)] = &User{Address: common.HexToAddress(a)}
	}

	newChallenge := func(h http.HandlerFunc) string {
		var res struct {
			ID string `json:"challenge_id"`
		}
		if err := json.NewDecoder(serveAs(h, alice, "", "").Body).Decode(&res); err != nil {
			t.Fatal(err)
		}
		return res.ID
	}
	hashID := newChallenge(hashChallengeHandler)
	encryptID := newChallenge(encryptChallengeHandler)

	cases := []struct {
		name    string
		handler http.HandlerFunc
		address string
		id      string
	}{
		{"unknown user, hash", submitHashHandler, nobody, hashID},
		{"unknown user, encrypt", submitEncryptHandler, nobody, encryptID},
		{"another user, hash", submitHashHandler, bob, hashID},
		{"another user, encrypt", submitEncryptHandler, bob, encryptID},
		{"hash challenge on encrypt route", submitEncryptHandler, alice, hashID},
		{"encrypt challenge on hash route", submitHashHandler, alice, encryptID},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := serveAs(c.handler, c.address, c.id, `{"hash":"00","ciphertext":"00"}`)
			if w.Code < 400 || w.Code >= 500 {
				t.Errorf("status = %d, want 4xx", w.Code)
			}
		})
	}
	for _, a := range []string{alice, bob} {
		if score := users[common.HexToAddress(a)].Score; score != 0 {
			t.Errorf("score of %s = %d, want 0", a, score)
		}
	}
}
