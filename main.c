#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <openssl/pem.h>
#include <openssl/evp.h>

#include "qcbor/qcbor_encode.h"
#include "qcbor/UsefulBuf.h"

#include "t_cose/t_cose_sign1_sign.h"


static void print_hex_buf(const uint8_t *buf, size_t len)
{
    for(size_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
}


static int build_eat_payload(uint8_t *buffer,
                             size_t buffer_size,
                             struct q_useful_buf_c *payload_out)
{
    UsefulBuf buf = {buffer, buffer_size};
    UsefulBufC encoded;
    QCBOREncodeContext ec;

    const uint8_t ueid_bytes[] = {
        0x01, 0x02, 0x03, 0x04
    };

    const uint8_t nonce_bytes[] = {
        0xaa, 0xbb, 0xcc, 0xdd
    };

    const char implementation_id_str[] = "acme-implementation-id-000000001";

    const uint8_t bl_hash[] = {
        0x87, 0x42, 0x8f, 0xc5, 0x22, 0x80, 0x3d, 0x31,
        0x06, 0x5e, 0x7b, 0xce, 0x3c, 0xf0, 0x3f, 0xe4,
        0x75, 0x09, 0x66, 0x31, 0xe5, 0xe0, 0x7b, 0xbd,
        0x7a, 0x0f, 0xde, 0x60, 0xc4, 0xcf, 0x25, 0xc7
    };

    const uint8_t signer_id[] = {
        0xac, 0xbb, 0x11, 0xc7, 0xe4, 0xda, 0x21, 0x72,
        0x05, 0x52, 0x3c, 0xe4, 0xce, 0x1a, 0x24, 0x5a,
        0xe1, 0xa2, 0x39, 0xae, 0x3c, 0x6b, 0xfd, 0x9e,
        0x78, 0x71, 0xf7, 0xe5, 0xd8, 0xba, 0xe8, 0x6b
    };

    UsefulBufC ueid = {ueid_bytes, sizeof(ueid_bytes)};
    UsefulBufC nonce = {nonce_bytes, sizeof(nonce_bytes)};
    UsefulBufC implementation_id = {
        implementation_id_str,
        sizeof(implementation_id_str) - 1
    };
    UsefulBufC bl_hash_buf = {bl_hash, sizeof(bl_hash)};
    UsefulBufC signer_id_buf = {signer_id, sizeof(signer_id)};

    QCBOREncode_Init(&ec, buf);

    QCBOREncode_OpenMap(&ec);

    QCBOREncode_AddTextToMapN(
        &ec, 265, UsefulBuf_FromSZ("http://arm.com/psa/2.0.0")
    );
    QCBOREncode_AddBytesToMapN(&ec, 256, ueid);
    QCBOREncode_AddBytesToMapN(&ec, 10, nonce);
    QCBOREncode_AddBytesToMapN(&ec, 2396, implementation_id);
    QCBOREncode_AddInt64ToMapN(&ec, 2395, 12288);

    QCBOREncode_OpenArrayInMapN(&ec, 2399);

    QCBOREncode_OpenMap(&ec);
    QCBOREncode_AddTextToMapN(&ec, 1, UsefulBuf_FromSZ("BL"));
    QCBOREncode_AddBytesToMapN(&ec, 2, bl_hash_buf);
    QCBOREncode_AddTextToMapN(&ec, 4, UsefulBuf_FromSZ("2.1.0"));
    QCBOREncode_AddBytesToMapN(&ec, 5, signer_id_buf);
    QCBOREncode_CloseMap(&ec);

    QCBOREncode_CloseArray(&ec);
    QCBOREncode_CloseMap(&ec);

    QCBORError err = QCBOREncode_Finish(&ec, &encoded);
    if(err != QCBOR_SUCCESS) {
        printf("payload encode failed: %d\n", err);
        return -1;
    }

    payload_out->ptr = encoded.ptr;
    payload_out->len = encoded.len;
    return 0;
}


/* OpenSSL PEM から秘密鍵を読む例 */
static int load_signing_key(const char *pem_path, struct t_cose_key *key_out)
{
    FILE *fp = fopen(pem_path, "r");
    if(!fp) {
        perror("fopen key");
        return -1;
    }

    EVP_PKEY *pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);

    if(!pkey) {
        printf("PEM_read_PrivateKey failed\n");
        return -1;
    }

    key_out->crypto_lib = T_COSE_CRYPTO_LIB_OPENSSL;
    key_out->k.key_ptr = pkey;

    return 0;
}


static int sign_cose_sign1(struct t_cose_key signing_key,
                           struct q_useful_buf_c payload,
                           uint8_t *out_buf,
                           size_t out_buf_size,
                           struct q_useful_buf_c *cose_out)
{
    enum t_cose_err_t result;
    struct t_cose_sign1_sign_ctx sign_ctx;
    struct q_useful_buf output = {out_buf, out_buf_size};

    t_cose_sign1_sign_init(&sign_ctx, 0, T_COSE_ALGORITHM_ES256);
    t_cose_sign1_set_signing_key(&sign_ctx, signing_key, NULL_Q_USEFUL_BUF_C);

    result = t_cose_sign1_sign(&sign_ctx, payload, output, cose_out);
    if(result != T_COSE_SUCCESS) {
        printf("t_cose_sign1_sign failed: %d\n", result);
        return -1;
    }

    return 0;
}

static void free_signing_key(struct t_cose_key key)
{
    if(key.crypto_lib == T_COSE_CRYPTO_LIB_OPENSSL && key.k.key_ptr != NULL) {
        EVP_PKEY_free(key.k.key_ptr);
    }
}

int main(void)
{
    uint8_t payload_storage[512];
    uint8_t cose_storage[1024];

    struct q_useful_buf_c payload = {NULL, 0};
    struct q_useful_buf_c cose = {NULL, 0};
    struct t_cose_key signing_key;

    memset(&signing_key, 0, sizeof(signing_key));

    if(build_eat_payload(payload_storage, sizeof(payload_storage), &payload) != 0) {
        return 1;
    }

    printf("payload hex:\n");
    print_hex_buf((const uint8_t *)payload.ptr, payload.len);

    if(load_signing_key("ec256-private.pem", &signing_key) != 0) {
        return 1;
    }

    if(sign_cose_sign1(signing_key,
                       payload,
                       cose_storage,
                       sizeof(cose_storage),
                       &cose) != 0) {
        return 1;
    }

    printf("COSE_Sign1 hex:\n");
    print_hex_buf((const uint8_t *)cose.ptr, cose.len);

    FILE *f = fopen("eat_psa_like.cose", "wb");
    if(!f) {
        perror("fopen output");
        return 1;
    }

    fwrite(cose.ptr, 1, cose.len, f);
    fclose(f);

    printf("wrote eat_psa_like.cose (%zu bytes)\n", cose.len);
    free_signing_key(signing_key);
    return 0;
}