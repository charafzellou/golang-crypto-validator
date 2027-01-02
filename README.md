# Cryptography challenge in Go: SHA-256 hashing and RSA encryption

A client and server exercise for practising cryptography over an HTTP API. The provided Go server issues hashing and encryption challenges; you write the client that solves them and collects points.

If you are doing the exercise, write your own client before opening `client/`, which contains the author's implementation, and use `server/` only to run the server.

## What you will practise

- Computing SHA-256 hashes and using RSA public keys
- Calling a REST API that exchanges JSON
- Answering challenges that expire
- Handling errors and keeping track of a score

## Run the server

You need Go 1.22.5 or later. On recent macOS versions, use Go 1.23 or later: programs built with Go 1.22 can crash at launch with `missing LC_UUID load command`. A dev container configuration is included.

```bash
git clone https://github.com/charafzellou/golang-crypto-validator.git
cd golang-crypto-validator
go run ./server
```

Run the tests with `go test ./...`. The server listens on port 3000, on all interfaces, over plain HTTP. Users and scores are kept in memory and are lost on restart.

```bash
curl http://localhost:3000/ping
```

The author's client takes the server address as a flag, by default `http://localhost:3000`: `go run ./client -server http://host:3000`.

## Your task

Write a client, in any language, that:

1. subscribes with a name and an Ethereum-format address (`0x` followed by 40 hexadecimal characters; no wallet or blockchain connection is involved);
2. requests and solves both kinds of challenge;
3. reads its current score;
4. logs errors and carries on, including when handling several challenges at once.

### Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/ping` | Check that the server is up |
| POST | `/subscribe` | Register, with a JSON body `{"name": "...", "address": "0x..."}` |
| GET | `/info/{address}` | Read your name and score |
| GET | `/challenge/hash/{address}` | Get a hash challenge: `sentence`, `challenge_id` |
| POST | `/challenge/hash/{address}/{challengeID}` | Submit `{"hash": "<hex>"}` |
| GET | `/challenge/encrypt/{address}` | Get an encryption challenge: `sentence`, `public_key` (PEM), `challenge_id` |
| POST | `/challenge/encrypt/{address}/{challengeID}` | Submit `{"ciphertext": "<hex>"}` |

For a hash challenge, send back the SHA-256 hash of the sentence as lowercase hex. For an encryption challenge, encrypt the sentence with the RSA public key you received (2048 bits, PKCS#1 PEM) using RSA-OAEP with SHA-256 and no label, and send back the ciphertext as hex.

### Scoring

A solved challenge earns 1 point. A wrong hash, or a ciphertext that cannot be decrypted or decrypts to the wrong sentence, costs 3 points. Every user starts at 0. A challenge can only be answered by the user who requested it, on the route of the same type. Challenges expire after 5 minutes. The server logs a winner when a user reaches 30 points; any bonus is up to the instructor.

### Bonus ideas

- A user interface showing score and challenge status
- Automatic retries with exponential backoff
- Additional cryptographic algorithms

### Submission

Submit your client code with a short report on your approach, the difficulties you met and how you solved them, and what you would improve with more time.

## Licence

[GNU Affero General Public License v3.0](LICENSE).
