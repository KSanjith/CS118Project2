#include <unistd.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "libsecurity.h"
#include "io.h"
#include "consts.h"

int state_sec = 0;
char *hostname = NULL;
EVP_PKEY *priv_key = NULL;
tlv *client_hello = NULL;
tlv *server_hello = NULL;
bool inc_mac = false;

// Track nonces for key derivation
static uint8_t client_nonce[NONCE_SIZE];
static uint8_t server_nonce[NONCE_SIZE];

// Externs mapping to libsecurity.c globals
extern EVP_PKEY* ec_ca_public_key;
extern EVP_PKEY* ec_peer_public_key;
extern uint8_t* public_key;
extern size_t pub_key_size;
extern uint8_t* certificate;
extern size_t cert_size;

static uint64_t read_be_uint(const uint8_t* bytes, size_t nbytes) {
    // TODO: parse an unsigned integer from a big-endian byte sequence.
    // Hint: this is used for certificate lifetime fields.

    uint64_t val = 0;
    for (size_t i = 0; i < nbytes; i++) {
        val = (val << 8) | bytes[i];
    }
    return val;
}

static bool parse_lifetime_window(const tlv* life, uint64_t* start_ts, uint64_t* end_ts) {
    // TODO: decode [not_before || not_after] from CERTIFICATE/LIFETIME.
    // Return false on malformed input (NULL pointers, wrong length, invalid range).

    if (!life || life->type != LIFETIME || life->length != 16 || !life->val) {
        return false; // malformed input
    }
    *start_ts = read_be_uint(life->val, 8);
    *end_ts = read_be_uint(life->val + 8, 8);
    if (*end_ts < *start_ts) {
        return false; // invalid range
    }
    return true;
}

static void enforce_lifetime_valid(const tlv* life) {
    // TODO: enforce lifetime validity against current time.
    // Exit with code 1 for invalid/expired cert, code 6 for malformed time inputs.

    uint64_t start, end;
    if (!parse_lifetime_window(life, &start, &end)) {
        exit(6); // Malformed (time inputs) Message
    }
    uint64_t now = (uint64_t)time(NULL);
    if (now < start || now > end) {
        exit(1); // Bad Certificate (Expired)
    }
}

void init_sec(int initial_state, char* peer_host, bool bad_mac) {
    state_sec = initial_state;
    hostname = peer_host;
    inc_mac = bad_mac;
    init_io();

    // TODO: initialize keys and role-specific state.
    // Client side: load CA public key and prepare ephemeral keypair.
    // Server side: load certificate and prepare ephemeral keypair.

    if (state_sec == CLIENT_CLIENT_HELLO_SEND) {
        // Client Side: Load CA cert and generate ephemeral keypair
        load_ca_public_key("ca_public_key.bin");
        generate_private_key();
        derive_public_key();
    } else if (state_sec == SERVER_CLIENT_HELLO_AWAIT) {
        // Server Side: Load full TLS cert and generate ephemeral keypair
        load_certificate("server_cert.bin");
        generate_private_key();
        derive_public_key();
    }
}

ssize_t input_sec(uint8_t* out_buf, size_t out_cap) {
    switch ( state_sec ) {
    case CLIENT_CLIENT_HELLO_SEND: {
        print("SEND CLIENT HELLO");
        // TODO: build CLIENT_HELLO with VERSION_TAG, NONCE, and PUBLIC_KEY TLVs.
        // Save client nonce for later key derivation and advance to CLIENT_SERVER_HELLO_AWAIT.

        client_hello = create_tlv(CLIENT_HELLO);
        
        tlv* version = create_tlv(VERSION_TAG);
        uint8_t v = PROTOCOL_VERSION;
        add_val(version, &v, 1);
        add_tlv(client_hello, version); // add VERSION_TAG

        generate_nonce(client_nonce, NONCE_SIZE);
        tlv* nonce_tlv = create_tlv(NONCE);
        add_val(nonce_tlv, client_nonce, NONCE_SIZE);
        add_tlv(client_hello, nonce_tlv); // add NONCE

        tlv* pub_tlv = create_tlv(PUBLIC_KEY);
        add_val(pub_tlv, public_key, pub_key_size);
        add_tlv(client_hello, pub_tlv); // add PUBLIC_KEY

        uint16_t len = serialize_tlv(out_buf, client_hello);
        state_sec = CLIENT_SERVER_HELLO_AWAIT; // advance state
        return len;
    }
    case SERVER_SERVER_HELLO_SEND: {
        print("SEND SERVER HELLO");
        // TODO: build SERVER_HELLO with NONCE, CERTIFICATE, PUBLIC_KEY, HANDSHAKE_SIGNATURE.
        // Sign the expected handshake transcript, derive session keys, then enter DATA_STATE.
        server_hello = create_tlv(SERVER_HELLO);
        
        generate_nonce(server_nonce, NONCE_SIZE);
        tlv* nonce_tlv = create_tlv(NONCE);
        add_val(nonce_tlv, server_nonce, NONCE_SIZE);
        add_tlv(server_hello, nonce_tlv); // add NONCE

        tlv* cert_tlv = deserialize_tlv(certificate, cert_size);
        if (!cert_tlv) {
            exit(6); // Malformed Message
        }
        add_tlv(server_hello, cert_tlv); // add CERTIFICATE

        tlv* pub_tlv = create_tlv(PUBLIC_KEY);
        add_val(pub_tlv, public_key, pub_key_size);
        add_tlv(server_hello, pub_tlv); // add PUBLIC_KEY

        // Compute handshake signature over Client Hello + Server Nonce + Server Public Key
        uint8_t sig_data[4096];
        uint16_t sig_len = 0;
        sig_len += serialize_tlv(sig_data + sig_len, client_hello);
        sig_len += serialize_tlv(sig_data + sig_len, nonce_tlv);
        sig_len += serialize_tlv(sig_data + sig_len, pub_tlv);

        // Temporarily swap to Identity Key to sign the handshake
        EVP_PKEY* ephem_key = get_private_key();
        load_private_key("server_key.bin");
        
        uint8_t sig_buf[255];
        size_t s_len = sign(sig_buf, sig_data, sig_len);
        
        set_private_key(ephem_key);

        tlv* sig_tlv = create_tlv(HANDSHAKE_SIGNATURE);
        add_val(sig_tlv, sig_buf, s_len);
        add_tlv(server_hello, sig_tlv); // add HANDSHAKE_SIGNATURE

        uint16_t len = serialize_tlv(out_buf, server_hello);
        
        // Derive session keys
        derive_secret();
        uint8_t salt[64];
        memcpy(salt, client_nonce, 32);
        memcpy(salt + 32, server_nonce, 32);
        derive_keys(salt, 64);

        state_sec = DATA_STATE; // advance state
        return len;
    }
    case DATA_STATE: {
        // TODO: read plaintext from stdin, encrypt it, compute MAC, serialize DATA TLV.
        // If `inc_mac` is true, intentionally corrupt the MAC for testing.

        uint8_t plain_buf[2048];
        ssize_t plain_len = input_io(plain_buf, sizeof(plain_buf)); // read plaintext from stdin
        if (plain_len <= 0) {
            return 0; // empty input
        }

        uint8_t iv_buf[IV_SIZE];
        uint8_t cipher_buf[2048 + 64]; 
        size_t cipher_len = encrypt_data(iv_buf, cipher_buf, plain_buf, plain_len); // encrypt plaintext

        tlv* data_tlv = create_tlv(DATA);
        
        tlv* iv_tlv = create_tlv(IV);
        add_val(iv_tlv, iv_buf, IV_SIZE);
        add_tlv(data_tlv, iv_tlv);
        
        tlv* cipher_tlv = create_tlv(CIPHERTEXT);
        add_val(cipher_tlv, cipher_buf, cipher_len);
        
        // HMAC over Serialized IV + Serialized Ciphertext
        uint8_t mac_data[4096];
        uint16_t mac_data_len = 0;
        mac_data_len += serialize_tlv(mac_data + mac_data_len, iv_tlv);
        mac_data_len += serialize_tlv(mac_data + mac_data_len, cipher_tlv);

        uint8_t mac_buf[MAC_SIZE];
        hmac(mac_buf, mac_data, mac_data_len);

        if (inc_mac) {
            mac_buf[0] ^= 0xFF; // Intentionally corrupting for testing
        }

        tlv* mac_tlv = create_tlv(MAC);
        add_val(mac_tlv, mac_buf, MAC_SIZE);
        
        add_tlv(data_tlv, mac_tlv);
        add_tlv(data_tlv, cipher_tlv);

        uint16_t len = serialize_tlv(out_buf, data_tlv); // Serialize DATA TLV
        free_tlv(data_tlv);
        return len;
    }
    default:
        // TODO: handle unexpected states.
        return (ssize_t) 0; // Return 0?
    }
}

void output_sec(uint8_t* in_buf, size_t in_len) {
    switch (state_sec) {
    case SERVER_CLIENT_HELLO_AWAIT: {
        print("RECV CLIENT HELLO");
        // TODO: parse CLIENT_HELLO, validate required fields and protocol version.
        // Load peer ephemeral key, store client nonce, and transition to SERVER_SERVER_HELLO_SEND.

        client_hello = deserialize_tlv(in_buf, in_len);
        if (!client_hello || client_hello->type != CLIENT_HELLO) {
            exit(6); // Malformed Message (invalid type)
        }

        tlv* version = get_tlv(client_hello, VERSION_TAG);
        if (!version || version->length != 1 || version->val[0] != PROTOCOL_VERSION) {
            exit(6); // Malformed Message (invalid version)
        }

        tlv* nonce_tlv = get_tlv(client_hello, NONCE);
        if (!nonce_tlv || nonce_tlv->length != NONCE_SIZE) {
            exit(6); // Malformed Message (invalid NONCE)
        }
        memcpy(client_nonce, nonce_tlv->val, NONCE_SIZE);

        tlv* pub_tlv = get_tlv(client_hello, PUBLIC_KEY); 
        if (!pub_tlv) {
            exit(6); // Malformed Message (invalif key)
        }
        load_peer_public_key(pub_tlv->val, pub_tlv->length); // load peer ephemeral key

        state_sec = SERVER_SERVER_HELLO_SEND; // change state
        break;
    }
    case CLIENT_SERVER_HELLO_AWAIT: {
        print("RECV SERVER HELLO");
        // TODO: parse SERVER_HELLO and verify certificate chain/lifetime/hostname.
        // Verify handshake signature, load server ephemeral key, derive keys, enter DATA_STATE.
        // Required exit codes: bad cert(1), bad identity(2), bad handshake sig(3), malformed(6).

        server_hello = deserialize_tlv(in_buf, in_len);
        if (!server_hello || server_hello->type != SERVER_HELLO) {
            exit(6); // Malformed Message (invalid type)
        }

        tlv* nonce_tlv = get_tlv(server_hello, NONCE);
        if (!nonce_tlv || nonce_tlv->length != NONCE_SIZE) {
            exit(6); // Malformed Message (invalid NONCE)
        }
        memcpy(server_nonce, nonce_tlv->val, NONCE_SIZE);

        tlv* cert_tlv = get_tlv(server_hello, CERTIFICATE);
        if (!cert_tlv) {
            exit(6); // Malformed Message (invalid cert)
        }

        tlv* dns_tlv = get_tlv(cert_tlv, DNS_NAME);
        if (!dns_tlv) {
            exit(2); // Bad Identity
        }
        
        size_t h_len = strlen(hostname);
        size_t cert_len = dns_tlv->length;
        // Trim null terminator if certificate has included it
        if (cert_len > 0 && dns_tlv->val[cert_len - 1] == '\0') {
            cert_len--;
        }
        
        if (cert_len != h_len || strncmp((char*)dns_tlv->val, hostname, h_len) != 0) {
            exit(2); // Bad Identity
        }
        
        tlv* life_tlv = get_tlv(cert_tlv, LIFETIME);
        enforce_lifetime_valid(life_tlv);

        tlv* cert_pub_tlv = get_tlv(cert_tlv, PUBLIC_KEY);
        tlv* cert_sig_tlv = get_tlv(cert_tlv, SIGNATURE);
        if (!cert_pub_tlv || !cert_sig_tlv) {
            exit(6); // Malformed Message
        }

        // Verify CA signature over DNS + PublicKey + Lifetime
        uint8_t cert_data[4096];
        uint16_t cert_data_len = 0;
        cert_data_len += serialize_tlv(cert_data + cert_data_len, dns_tlv);
        cert_data_len += serialize_tlv(cert_data + cert_data_len, cert_pub_tlv);
        cert_data_len += serialize_tlv(cert_data + cert_data_len, life_tlv);
        
        if (verify(cert_sig_tlv->val, cert_sig_tlv->length, cert_data, cert_data_len, ec_ca_public_key) != 1) {
            exit(1); // Bad Certificate (cert verification fails)
        }

        tlv* sig_tlv = get_tlv(server_hello, HANDSHAKE_SIGNATURE);
        tlv* serv_pub_tlv = get_tlv(server_hello, PUBLIC_KEY);
        if (!sig_tlv || !serv_pub_tlv) {
            exit(6); // Malformed Message
        }

        // Verify Server Identity handshake signature
        uint8_t sig_data[4096];
        uint16_t sig_len = 0;
        sig_len += serialize_tlv(sig_data + sig_len, client_hello);
        sig_len += serialize_tlv(sig_data + sig_len, nonce_tlv);
        sig_len += serialize_tlv(sig_data + sig_len, serv_pub_tlv);

        // Temporarily load Identity public key extracted from the validated Certificate
        EVP_PKEY* old_peer = ec_peer_public_key;
        load_peer_public_key(cert_pub_tlv->val, cert_pub_tlv->length);
        int valid = verify(sig_tlv->val, sig_tlv->length, sig_data, sig_len, ec_peer_public_key);
        ec_peer_public_key = old_peer; // Restore ephemeral key state for derivation
        
        if (valid != 1) {
            exit(3); // Bad Hanshake Signature
        }

        load_peer_public_key(serv_pub_tlv->val, serv_pub_tlv->length); // Load Ephemeral peer key
        
        derive_secret();
        uint8_t salt[64];
        memcpy(salt, client_nonce, 32);
        memcpy(salt + 32, server_nonce, 32);
        derive_keys(salt, 64);

        state_sec = DATA_STATE; // Change state
        break;
    }
    case DATA_STATE: {
        // TODO: parse DATA, verify MAC before decrypting, then output plaintext.
        // Required exit code: bad MAC(5), malformed(6).
        size_t offset = 0;
        while (offset < in_len) {
            tlv* data_tlv = deserialize_tlv(in_buf + offset, in_len - offset);
            if (!data_tlv || data_tlv->type != DATA) {
                exit(6); // Malformed Message
            }

            tlv* iv_tlv = get_tlv(data_tlv, IV);
            tlv* mac_tlv = get_tlv(data_tlv, MAC);
            tlv* cipher_tlv = get_tlv(data_tlv, CIPHERTEXT);
            
            // Ensure all fields exist and have expected lengths
            if (!iv_tlv || !mac_tlv || !cipher_tlv) {
                exit(6); // Malformed Message
            }
            if (iv_tlv->length != IV_SIZE || mac_tlv->length != MAC_SIZE) {
                exit(6); // Malformed Message
            }

            uint8_t mac_data[4096];
            uint16_t mac_data_len = 0;
            mac_data_len += serialize_tlv(mac_data + mac_data_len, iv_tlv);
            mac_data_len += serialize_tlv(mac_data + mac_data_len, cipher_tlv);

            uint8_t calc_mac[MAC_SIZE];
            hmac(calc_mac, mac_data, mac_data_len);

            if (memcmp(calc_mac, mac_tlv->val, MAC_SIZE) != 0) {
                exit(5); // Bad MAC (integrity check failed)
            }

            uint8_t plain_buf[4096];
            size_t plain_len = decrypt_cipher(plain_buf, cipher_tlv->val, cipher_tlv->length, iv_tlv->val);
            
            output_io(plain_buf, plain_len);
            
            // Calculate total bytes consumed by TLV to advance the offset
            uint16_t tlv_total_len = 1; // Type byte
            if (data_tlv->length <= VN3 - 1) {
                tlv_total_len += 1; // 1 byte for length
            } else {
                tlv_total_len += 3; // 3 bytes for length (VN3 + 16-bit length)
            }
            tlv_total_len += data_tlv->length; // Payload
            
            offset += tlv_total_len;
            free_tlv(data_tlv);
        }
        break;
    }
    default:
        // TODO: handle unexpected states.
        break;
    }
}
