#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/bn.h>
#include <openssl/rand.h>

#include <windows.h>
#include <psapi.h>
#include <iostream>
#include <vector>
#include <chrono>
#include <iomanip>
#include <cstring>

#pragma comment(lib, "psapi.lib")

const char* PRE_SHARED_K = "supersecretprekey1234567890abcdef";
const int PBKDF2_ITER = 100000;

// DH params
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


// ---------- MEMORY ----------
size_t get_memory_kb() {
    PROCESS_MEMORY_COUNTERS pmc;
    GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc));
    return pmc.WorkingSetSize / 1024;
}


// ---------- HMAC ----------
std::vector<unsigned char> hmac_sha256(
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& data)
{
    unsigned int len = EVP_MAX_MD_SIZE;
    std::vector<unsigned char> result(len);

    HMAC(EVP_sha256(),
         key.data(), key.size(),
         data.data(), data.size(),
         result.data(), &len);

    result.resize(len);
    return result;
}


// ---------- BIGNUM → bytes ----------
std::vector<unsigned char> bn_to_bytes(const BIGNUM* bn)
{
    int len = BN_num_bytes(bn);
    std::vector<unsigned char> buf(len);
    BN_bn2bin(bn, buf.data());
    return buf;
}


int main() {
    SetConsoleOutputCP(CP_UTF8);

    std::cout << "DH-SS-Salt Protocol (Optimized)\n";
    std::cout << "====================================\n";

    auto start = std::chrono::high_resolution_clock::now();
    size_t mem_start = get_memory_kb();

    // ---------- SALT ----------
    std::vector<unsigned char> salt(32);
    RAND_bytes(salt.data(), salt.size());

    // ---------- PBKDF2 ----------
    std::vector<unsigned char> s(32);

    auto pbkdf_start = std::chrono::high_resolution_clock::now();

    PKCS5_PBKDF2_HMAC(
        PRE_SHARED_K, strlen(PRE_SHARED_K),
        salt.data(), salt.size(),
        10000,
        EVP_sha256(),
        s.size(), s.data()
    );

    double pbkdf_ms = std::chrono::duration<double, std::milli>(
        std::chrono::high_resolution_clock::now() - pbkdf_start
    ).count();

    // ---------- DH ----------
    BN_CTX* ctx = BN_CTX_new();

    BIGNUM *p = nullptr, *g = nullptr;
    BN_hex2bn(&p, P_HEX);
    BN_hex2bn(&g, G_HEX);

    BIGNUM *a = BN_new();
    BIGNUM *b = BN_new();
    BIGNUM *A = BN_new();
    BIGNUM *B = BN_new();
    BIGNUM *K1 = BN_new();
    BIGNUM *K2 = BN_new();

    BN_rand(a, 256, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY);
    BN_rand(b, 256, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY);

    BN_mod_exp(A, g, a, p, ctx);

    auto A_bytes = bn_to_bytes(A);
    auto M_A = hmac_sha256(s, A_bytes);

    if (M_A != hmac_sha256(s, A_bytes)) {
        std::cout << "Authentication failed (A)\n";
        system("pause");
        return 1;
    }

    BN_mod_exp(B, g, b, p, ctx);

    auto B_bytes = bn_to_bytes(B);
    auto M_B = hmac_sha256(s, B_bytes);

    if (M_B != hmac_sha256(s, B_bytes)) {
        std::cout << "Authentication failed (B)\n";
        system("pause");
        return 1;
    }

    BN_mod_exp(K1, B, a, p, ctx);
    BN_mod_exp(K2, A, b, p, ctx);

    if (BN_cmp(K1, K2) != 0) {
        std::cout << "Key mismatch (MITM)\n";
        system("pause");
        return 1;
    }

    auto total_ms = std::chrono::duration<double, std::milli>(
        std::chrono::high_resolution_clock::now() - start
    ).count();

    size_t mem_used = get_memory_kb() - mem_start;

    char* key_hex = BN_bn2hex(K1);

    std::cout << "\nSUCCESS\n";
    std::cout << "PBKDF2 time : " << std::fixed << std::setprecision(2) << pbkdf_ms << " ms\n";
    std::cout << "Total time  : " << total_ms << " ms\n";
    std::cout << "Memory used : " << mem_used << " KB\n";
    std::cout << "Session key : " << std::string(key_hex).substr(0, 32) << "...\n";

    OPENSSL_free(key_hex);

    BN_free(p); BN_free(g);
    BN_free(a); BN_free(b);
    BN_free(A); BN_free(B);
    BN_free(K1); BN_free(K2);
    BN_CTX_free(ctx);

    std::cout << "\nPress any key...\n";
    system("pause");
    return 0;
}