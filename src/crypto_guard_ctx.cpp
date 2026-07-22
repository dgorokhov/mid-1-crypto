
#include "crypto_guard_ctx.h"
#include <openssl/evp.h>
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
    std::iostream &inStream_;
    std::iostream &outStream_;
    std::string password_;
    AesCipherParams params_;
    Sha256Params shaparams_;


void CreateCipherParamsFromPassword(const std::string &password) {

    constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

    int result = EVP_BytesToKey(params_.cipher, EVP_sha256(), salt.data(),
                                reinterpret_cast<const unsigned char *>(password.data()), 
                                password.size(), 1,
                                params_.key.data(), params_.iv.data());

    if (result == 0) {
        throw std::runtime_error{"Failed to create a key from password"};
    }
}
public:
     Impl(std::iostream &inStream, std::iostream &outStream, const std::string &password, int encrypt) 
        : inStream_(inStream), outStream_(outStream), password_(password) {
        CreateCipherParamsFromPassword(password);
        params_.encrypt = encrypt;
        OpenSSL_add_all_algorithms();
    }
    ~Impl(){ EVP_cleanup();}

//проедура полагает что потоки открыты.
void ProcessStream() {

    constexpr size_t BUFFER_SIZE=1024*64;

    std::vector<unsigned char> outBuf(BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH);
    std::vector<unsigned char> inBuf(BUFFER_SIZE);
    int outLen;
     
        if (!inStream_.good()) 
            throw std::runtime_error("Input stream is in a bad state.");
        
        if (!outStream_.good()) 
            throw std::runtime_error("Output stream is in a bad state.");
    
              
        auto ctx = std::unique_ptr
            <EVP_CIPHER_CTX, decltype([](EVP_CIPHER_CTX* p){ EVP_CIPHER_CTX_free(p); })>
            (EVP_CIPHER_CTX_new());

        // Инициализируем cipher
        EVP_CipherInit_ex(ctx.get(), params_.cipher, nullptr, 
                            params_.key.data(), params_.iv.data(), params_.encrypt);


    // ... настройка контекста OpenSSL ...
    // 2. Основной цикл обработки
    while (inStream_.read(reinterpret_cast<char*>(inBuf.data()), BUFFER_SIZE) || inStream_.gcount() > 0) {
        std::streamsize bytesRead = inStream_.gcount();

        if (EVP_CipherUpdate(ctx.get(), outBuf.data(), &outLen, 
                            inBuf.data(), static_cast<int>(bytesRead)) != 1) 
                            {
            throw std::runtime_error("OpenSSL cipher update failed.");
        }

        if (outLen > 0) {
            outStream_.write(reinterpret_cast<const char*>(outBuf.data()), outLen);
            
            // write erorСРАЗУ ПРОВЕРЯЕМ ЗАПИСЬ: А вдруг на флешке кончилось место прямо сейчас?
            if (!outStream_) {
                throw std::runtime_error("Write error.");
            }
        }
    }
    // 3. ПРОВЕРКА ПОСЛЕ ЦИКЛА: Почему мы вышли из while?
    // Если мы вышли из-за конца файла — inStream_.eof() будет true (это норма).
    // Но если флешку выдернули — выставится badbit или failbit БЕЗ флага eof.
    if (inStream_.bad() || (inStream_.fail() && !inStream_.eof())) {
        throw std::runtime_error("Read error in process! Input media was disconnected or corrupted.");
    }

    // 4. Только если всё честно дочиталось, делаем финализацию
    if (EVP_CipherFinal_ex(ctx.get(), outBuf.data(), &outLen) != 1) {
        throw std::runtime_error("Password is wrong or/and decrypted file is damaged.");
    }

    if (outLen > 0) {
        outStream_.write(reinterpret_cast<const char*>(outBuf.data()), outLen);
    }
}

std::string GetChecksum() {
    
    if (!inStream_) 
       throw std::runtime_error("Input stream is in bad state.");
    
    // 2. Инициализируем УМНЫЙ УКАЗАТЕЛЬ для контекста хэширования OpenSSL
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(
        EVP_MD_CTX_new(), 
        &EVP_MD_CTX_free
    );
   
    if (!ctx) {
        throw std::runtime_error("OpenSSL MD context init error.");
    }

    if (EVP_DigestInit_ex(ctx.get(), shaparams_.md, nullptr) != 1) {
        throw std::runtime_error("OpenSSL digest initialization failed.");
    }

    constexpr size_t BUFFER_SIZE = 4096;
    std::vector<unsigned char> buffer(BUFFER_SIZE);

    while (inStream_.read(reinterpret_cast<char*>(buffer.data()), BUFFER_SIZE) || inStream_.gcount() > 0) {
        std::streamsize bytesRead = inStream_.gcount();

        // Скармливаем очередную порцию байт в хэш-машину
        if (EVP_DigestUpdate(ctx.get(), buffer.data(), static_cast<int>(bytesRead)) != 1) {
            throw std::runtime_error("OpenSSL digest update failed");
        }
    }

    // 5. Проверяем, не выдернули ли флешку посреди чтения
    if (inStream_.bad() || (inStream_.fail() && !inStream_.eof())) {
        throw std::runtime_error("Read error during checksum calculation.");
    }

    // 6. Финализируем хэш — OpenSSL записывает 32 байта в params.hash
    unsigned int hashLen = 0;
    if (EVP_DigestFinal_ex(ctx.get(), shaparams_.hash.data(), &hashLen) != 1) {
        throw std::runtime_error("OpenSSL digest finalization failed");
    }

    std::string hexHash;
    hexHash.reserve(64); // Хэш SHA-256 всегда состоит ровно из 64 символов
    for (size_t i = 0; i < shaparams_.DIGEST_SIZE; ++i) {
        // {:02x} делает ровно то же самое: 16-ричный вид, ширина 2, заполнение нулями
        hexHash += std::format("{:02x}", shaparams_.hash[i]);
    };
return hexHash;
}


};


////////////////////////////////////////////////////////////////////////
CryptoGuardCtx::CryptoGuardCtx() : pImpl_(nullptr) {}
CryptoGuardCtx::~CryptoGuardCtx() = default;
CryptoGuardCtx::CryptoGuardCtx(CryptoGuardCtx &&) noexcept = default;
CryptoGuardCtx &CryptoGuardCtx::operator=(CryptoGuardCtx &&) noexcept = default;

void CryptoGuard::CryptoGuardCtx::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string password) {
   
    pImpl_=std::make_unique<Impl>(inStream, outStream, password, 1);
    pImpl_.get()->ProcessStream();

}

void CryptoGuard::CryptoGuardCtx::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string password) {

    pImpl_=std::make_unique<Impl>(inStream, outStream, password, 0);
    pImpl_.get()->ProcessStream();

}

}  // namespace CryptoGuard
