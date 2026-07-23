#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <iostream>
#include <fstream>
#include <print>
#include <stdexcept>
#include <string>
#include <boost/program_options.hpp>



int main(int argc, char *argv[]) {
    
    
    try {
        using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;
        std::string password{}; //non empty 
        std::string checksum{};
        CryptoGuard::ProgramOptions options;

        //Parsing params and exiting if --help or no flags
        if (options.ParseAndCheckForExit(argc, argv)) return 0;
        
        //if OK, then get resources
        std::fstream inStream, outStream;
        inStream.open(options.GetInputFile(),std::ios::binary | std::ios::in);
        if (!inStream) {
            throw std::runtime_error("Failed to open input file.");
        }
        if (options.GetCommand()==COMMAND_TYPE::ENCRYPT || 
            options.GetCommand()==COMMAND_TYPE::DECRYPT) {
            outStream.open(options.GetOutputFile(),std::ios::binary | std::ios::out);
            if (!outStream) {
                throw std::runtime_error("Failed to open output file: path doesn't exist/unsufficient disk or rights.");
            }
            password=options.GetPassword();
        }
        
        CryptoGuard::CryptoGuardCtx guard;
        
        switch (options.GetCommand()) {
        
        case COMMAND_TYPE::ENCRYPT:
            guard.EncryptFile(inStream, outStream, password);
            std::print("File encoded successfully\n");
            break;

        case COMMAND_TYPE::DECRYPT:
            guard.DecryptFile(inStream, outStream, password);    
            std::print("File decoded successfully\n");
            break;

        case COMMAND_TYPE::CHECKSUM:
            checksum=guard.CalculateChecksum(inStream);
            std::print("Checksum: {}\n", checksum);
            break;

        default:
            throw std::runtime_error{"Unsupported command!"};
        }

    } catch (const boost::program_options::error& err) {
        std::print(std::cerr,"Parsing error: {}\n", err.what());
        return 1;
    } catch (const std::exception& err) {
        std::print(std::cerr, "{}\n", err.what());
        return 1;
    }
    return 0;
}

      /*
        std::string input = "01234567890123456789";
        std::string output;

        OpenSSL_add_all_algorithms();`

        auto params = CreateCipherParamsFromPassword("12341234");
        params.encrypt = 1;
        auto *ctx = EVP_CIPHER_CTX_new();

        // Инициализируем cipher
        EVP_CipherInit_ex(ctx, params.cipher, nullptr, params.key.data(), params.iv.data(), params.encrypt);

        std::vector<unsigned char> outBuf(16 + EVP_MAX_BLOCK_LENGTH);
        std::vector<unsigned char> inBuf(16);
        int outLen;

        // Обрабатываем первые N символов
        std::copy(input.begin(), std::next(input.begin(), 16), inBuf.begin());
        EVP_CipherUpdate(ctx, outBuf.data(), &outLen, inBuf.data(), static_cast<int>(16));
        for (int i = 0; i < outLen; ++i) {
            output.push_back(outBuf[i]);
        }

        // Обрабатываем оставшиеся символы
        std::copy(std::next(input.begin(), 16), input.end(), inBuf.begin());
        EVP_CipherUpdate(ctx, outBuf.data(), &outLen, inBuf.data(), static_cast<int>(input.size() - 16));
        for (int i = 0; i < outLen; ++i) {
            output.push_back(outBuf[i]);
        }

        // Заканчиваем работу с cipher
        EVP_CipherFinal_ex(ctx, outBuf.data(), &outLen);
        for (int i = 0; i < outLen; ++i) {
            output.push_back(outBuf[i]);
        }
        EVP_CIPHER_CTX_free(ctx);
        std::print("String encoded successfully. Result: '{}'\n\n", output);
        EVP_cleanup();
        //
        // Конец примера
        //

        CryptoGuard::ProgramOptions options;

        CryptoGuard::CryptoGuardCtx cryptoCtx;

        using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;
        switch (options.GetCommand()) {
        case COMMAND_TYPE::ENCRYPT:
            std::print("File encoded successfully\n");
            break;

        case COMMAND_TYPE::DECRYPT:
            std::print("File decoded successfully\n");
            break;

        case COMMAND_TYPE::CHECKSUM:
            std::print("Checksum: {}\n", "CHECKSUM_NOT_IMPLEMENTED");
            break;

        default:
            throw std::runtime_error{"Unsupported command"};
        }

    } catch (const std::exception &e) {
        std::print(std::cerr, "Error: {}\n", e.what());
        return 1;
    }

    return 0;
}

*/