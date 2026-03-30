#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/bn.h>
#include <openssl/rand.h>

#include <windows.h>
#include <iostream>
#include <vector>
#include <fstream>
#include <chrono>
#include <iomanip>

const char* PRE_SHARED_K = "supersecretprekey1234567890abcdef";
const int PBKDF2_ITER = 10000;

const char* P_HEX =
"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08"
"8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD"
"3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E"
"7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899F"
"A5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
"98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C"
"62F356208552BB9ED529077096966D670C354E4ABC9804F174"
"6C08CA18217C32905E462E36CE3BE39E772C180E86039B2783"
"A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497C"
"EA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

const char* G_HEX = "02";

std::vector<unsigned char> hmac_sha256(const std::vector<unsigned char>& key,
                                       const std::vector<unsigned char>& data)
{
    unsigned int len;
    std::vector<unsigned char> result(EVP_MAX_MD_SIZE);

    HMAC(EVP_sha256(), key.data(), key.size(),
         data.data(), data.size(),
         result.data(), &len);

    result.resize(len);
    return result;
}

std::vector<unsigned char> bn_to_bytes(const BIGNUM* bn)
{
    int len = BN_num_bytes(bn);
    std::vector<unsigned char> buf(len);
    BN_bn2bin(bn, buf.data());
    return buf;
}

int main() {
    SetConsoleOutputCP(CP_UTF8);

    std::cout << "[SERVER] Waiting for client...\n";

    // --- read msg1 ---
    std::ifstream in("msg1.bin", std::ios::binary);
    if (!in) {
        std::cout << "[SERVER] msg1.bin not found\n";
        system("pause");
        return 1;
    }

    std::vector<unsigned char> salt(32);
    in.read((char*)salt.data(), 32);

    std::vector<unsigned char> A_bytes(256);
    in.read((char*)A_bytes.data(), 256);

    std::vector<unsigned char> M_A(32);
    in.read((char*)M_A.data(), 32);

    in.close();

    std::cout << "[SERVER] Received A\n";

    // --- derive s ---
    std::vector<unsigned char> s(32);
    PKCS5_PBKDF2_HMAC(PRE_SHARED_K, strlen(PRE_SHARED_K),
                      salt.data(), salt.size(),
                      PBKDF2_ITER, EVP_sha256(),
                      32, s.data());

    // verify HMAC
    if (M_A != hmac_sha256(s, A_bytes)) {
        std::cout << "[SERVER] Authentication failed\n";
        system("pause");
        return 1;
    }

    std::cout << "[SERVER] Client verified\n";

    // --- DH ---
    BN_CTX* ctx = BN_CTX_new();

    BIGNUM *p = nullptr, *g = nullptr;
    BN_hex2bn(&p, P_HEX);
    BN_hex2bn(&g, G_HEX);

    BIGNUM *b = BN_new();
    BIGNUM *B = BN_new();
    BIGNUM *A = BN_bin2bn(A_bytes.data(), A_bytes.size(), NULL);
    BIGNUM *K = BN_new();

    BN_rand(b, 256, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY);
    BN_mod_exp(B, g, b, p, ctx);

    BN_mod_exp(K, A, b, p, ctx);

    auto B_bytes = bn_to_bytes(B);
    auto M_B = hmac_sha256(s, B_bytes);

    // --- write msg2 ---
    std::ofstream out("msg2.bin", std::ios::binary);
    out.write((char*)B_bytes.data(), B_bytes.size());
    out.write((char*)M_B.data(), M_B.size());
    out.close();

    char* key_hex = BN_bn2hex(K);

    std::cout << "[SERVER] Sent B\n";
    std::cout << "[SERVER] Session key: " << std::string(key_hex).substr(0, 32) << "...\n";

    OPENSSL_free(key_hex);
    BN_free(p); BN_free(g); BN_free(b); BN_free(B); BN_free(A); BN_free(K);
    BN_CTX_free(ctx);

    system("pause");
    return 0;
}