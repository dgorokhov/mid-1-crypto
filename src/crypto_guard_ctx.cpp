
#include "crypto_guard_ctx.h"
#include <openssl/evp.h>
#include <openssl/err.h>
#include <iostream> 
#include <memory> 
#include <vector> // Определяет методы записи базовых потоков
#include <array>

namespace CryptoGuard {

    struct AesCipherParams {
    static const size_t KEY_SIZE = 32;             // AES-256 key size
    static const size_t IV_SIZE = 16;              // AES block size (IV length)
    const EVP_CIPHER *cipher = EVP_aes_256_cbc();  // Cipher algorithm

    int encrypt;                              // 1 for encryption, 0 for decryption
    std::array<unsigned char, KEY_SIZE> key;  // Encryption key
    std::array<unsigned char, IV_SIZE> iv;    // Initialization vector
    };

    struct Sha256Params {
        static const size_t DIGEST_SIZE = 32;       // SHA-256 output size (256 bits = 32 bytes)
        const EVP_MD* md = EVP_sha256();            // Message Digest algorithm pointer
        std::array<unsigned char, DIGEST_SIZE> hash; // Buffer to store the final computed hash bytes
    };

// namespace CryptoGuard
class CryptoGuard::CryptoGuardCtx::Impl {
   
private:
    //vars are init-zing once!
    AesCipherParams params_{};
    Sha256Params shaparams_{};
    static constexpr size_t BUFFER_SIZE=1024*64;
    std::vector<unsigned char> outBuf_;
    std::vector<unsigned char> inBuf_;


void CreateCipherParamsFromPassword(const std::string &password, int encrypt) {

    constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

    int result = EVP_BytesToKey(params_.cipher, EVP_sha256(), salt.data(),
                                reinterpret_cast<const unsigned char *>(password.data()), 
                                password.size(), 1,
                                params_.key.data(), params_.iv.data());
    params_.encrypt=encrypt;
    if (result == 0) {
        throw std::runtime_error{"Failed to create a key from password"};
    }
}

void GetSSLErrorsAndThrow() {
    
    std::string allErrors{"\n\tOpenSSL: "};
    unsigned long errCode;
    //пока в стеке есть хоть один код ошибки (errCode != 0)
    while ((errCode = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(errCode, buf, sizeof(buf));
        
        if (!allErrors.empty()) {
            allErrors += "\n"; 
        }
        allErrors += buf;
    };
    throw std::runtime_error("OpenSSL error(s):\n" + allErrors);
}


public:

     Impl() : outBuf_(BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH), inBuf_(BUFFER_SIZE) {
        OpenSSL_add_all_algorithms();
    }
    ~Impl() {
        EVP_cleanup(); 
        //vectors will be freed auto-lly
    }

//проедура полагает что потоки открыты.
void ProcessStream(std::iostream &inStream, std::iostream &outStream, const std::string &password, int encrypt) {

    ERR_clear_error();
    if (!inStream.good()) 
        throw std::runtime_error("Input stream is in a bad state.");
        
    if (!outStream.good()) 
        throw std::runtime_error("Output stream is in a bad state.");
    
    auto ctx = std::unique_ptr
            <EVP_CIPHER_CTX, decltype([](EVP_CIPHER_CTX* p){ EVP_CIPHER_CTX_free(p); })>
            (EVP_CIPHER_CTX_new());
    if (!ctx) GetSSLErrorsAndThrow();

    CreateCipherParamsFromPassword(password, encrypt);
        // Инициализируем cipher
    if (EVP_CipherInit_ex(ctx.get(), params_.cipher, nullptr, 
                            params_.key.data(), params_.iv.data(), params_.encrypt) != 1) {
        GetSSLErrorsAndThrow();    
    }


    int outLen;
    // ... настройка контекста OpenSSL ...
    // 2. Основной цикл обработки
    while (inStream.read(reinterpret_cast<char*>(inBuf_.data()), BUFFER_SIZE) || inStream.gcount() > 0) {
        std::streamsize bytesRead = inStream.gcount();

        if (EVP_CipherUpdate(ctx.get(), outBuf_.data(), &outLen, 
                            inBuf_.data(), static_cast<int>(bytesRead)) != 1) 
                            {
            GetSSLErrorsAndThrow();    
        }

        if (outLen > 0) {
            outStream.write(reinterpret_cast<const char*>(outBuf_.data()), outLen);
            // write erorСРАЗУ ПРОВЕРЯЕМ ЗАПИСЬ: А вдруг на флешке кончилось место прямо сейчас?
            if (!outStream) {
                throw std::runtime_error("Write error.");
            }
        }
    }
    // 3. ПРОВЕРКА ПОСЛЕ ЦИКЛА: Почему мы вышли из while?
    // Если мы вышли из-за конца файла — inStream.eof() будет true (это норма).
    // Но если флешку выдернули — выставится badbit или failbit БЕЗ флага eof.
    if (inStream.bad() || (inStream.fail() && !inStream.eof())) {
        throw std::runtime_error("Read error! Input media was disconnected or corrupted.");
    }

    // 4. Только если всё честно дочиталось:
    if (EVP_CipherFinal_ex(ctx.get(), outBuf_.data(), &outLen) != 1) {
        GetSSLErrorsAndThrow();
    }

    if (outLen > 0) {
        outStream.write(reinterpret_cast<const char*>(outBuf_.data()), outLen);
    }

    // for reuse stremas
    inStream.clear();                 //  eofbit=0
    inStream.seekg(0, std::ios::beg); 
    outStream.clear();                  //all flags\=good
}

std::string GetChecksum(std::iostream &inStream) {
    
    ERR_clear_error();
    if (!inStream) 
       throw std::runtime_error("Input stream is in bad state.");
    
    // 2. Инициализируем УМНЫЙ УКАЗАТЕЛЬ для контекста хэширования OpenSSL
    //std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(VP_MD_CTX_new(),&EVP_MD_CTX_free);
   
    auto ctx = std::unique_ptr
         <EVP_MD_CTX, decltype([](EVP_MD_CTX* p){ EVP_MD_CTX_free( p);})>
         (EVP_MD_CTX_new());

    if (!ctx) GetSSLErrorsAndThrow();    
    
    if (EVP_DigestInit_ex(ctx.get(), shaparams_.md, nullptr) != 1) {
         GetSSLErrorsAndThrow();    
    }

    while (inStream.read(reinterpret_cast<char*>(inBuf_.data()), BUFFER_SIZE) || 
           inStream.gcount() > 0) {
        std::streamsize bytesRead = inStream.gcount();

        // Скармливаем очередную порцию байт в хэш-машину
        if (EVP_DigestUpdate(ctx.get(), inBuf_.data(), static_cast<int>(bytesRead)) != 1) {
             GetSSLErrorsAndThrow();    
        }
    }
    if (inStream.bad() || (inStream.fail() && !inStream.eof())) {
        throw std::runtime_error("Read error during checksum calculation.");
    }
    unsigned int hashLen = 0;
    if (EVP_DigestFinal_ex(ctx.get(), shaparams_.hash.data(), &hashLen) != 1) {
         GetSSLErrorsAndThrow();    
    }

    std::string hexHash;
    hexHash.reserve(64); // Хэш SHA-256 всегда =64 симв
        for (size_t i = 0; i < shaparams_.DIGEST_SIZE; ++i) {
        hexHash += std::format("{:02x}", shaparams_.hash[i]);
    };
    inStream.clear();
    inStream.seekg(0, std::ios::beg);
    return hexHash;
}

};


////////////////////////////////////////////////////////////////////////
CryptoGuardCtx::CryptoGuardCtx() : pImpl_(std::make_unique<Impl>()) {}
CryptoGuardCtx::~CryptoGuardCtx() = default;
CryptoGuardCtx::CryptoGuardCtx(CryptoGuardCtx &&) noexcept = default;
CryptoGuardCtx &CryptoGuardCtx::operator=(CryptoGuardCtx &&) noexcept = default;

void CryptoGuard::CryptoGuardCtx::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string password) {

    pImpl_.get()->ProcessStream(inStream, outStream, password, 1);

}

void CryptoGuard::CryptoGuardCtx::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string password) {

    pImpl_.get()->ProcessStream(inStream, outStream, password, 0);

}

std::string CryptoGuard::CryptoGuardCtx::CalculateChecksum(std::iostream &inStream) {

    std::string result = pImpl_.get()->GetChecksum(inStream);
    return result ;
}

}  // namespace CryptoGuard
