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
    } catch (const std::exception& err) {
        std::print(std::cerr, "{}\n", err.what());
        return 1;
    }
    return 0;
}

