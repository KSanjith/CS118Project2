# CS 118 Winter 26 Project 2

## Overview
This project implements a secure, encrypted transport layer in C, operating over a reliable network connection. The security protocol guarantees data privacy, integrity, and server authenticity using a custom 1-RTT handshake and Type-Length-Value (TLV) encoded message framing. 

## Protocol Architecture

### 1. The 1-RTT Handshake
The handshake establishes a secure session before any application data is transmitted.
* **CLIENT HELLO:** The client initiates the connection by generating 32 random bytes (Client Nonce) and its ephemeral ECDH public key. It packages these alongside the protocol version into a `CLIENT_HELLO` TLV and sends it to the server.
* **SERVER HELLO:** The server responds with its own 32-byte Nonce, its full TLS Certificate, and its ephemeral ECDH public key. To prove its identity, the server signs a serialized transcript of the handshake so far (`Client Hello` + `Server Nonce` + `Server Public Key`) using its Identity Private Key.
* **VERIFICATION:** The client validates the server's certificate against the trusted CA, ensures the certificate is within its valid lifetime, and verifies the DNS name matches the target hostname. Finally, it validates the handshake signature using the public key embedded in the verified certificate.

### 2. Secure Data Transmission
Once the handshake is complete and keys are derived, the protocol enters `DATA_STATE`.
* **Sending:** Plaintext is encrypted using AES-256-CBC with a randomly generated 16-byte Initialization Vector (IV). An HMAC-SHA256 is then calculated over the serialized IV and Ciphertext TLVs to ensure integrity.
* **Receiving:** The receiver extracts the IV, MAC, and Ciphertext. It first recalculates the HMAC to verify data integrity; if the MAC is valid, it decrypts the ciphertext back into plaintext.
