#pragma once

#include <boost/program_options.hpp>
#include <string>
#include <unordered_map>

//using namespace boost::program_options;

namespace CryptoGuard {

class ProgramOptions {
    
public:
    ProgramOptions();
    ~ProgramOptions();

    enum class COMMAND_TYPE {
        ENCRYPT,
        DECRYPT,
        CHECKSUM,
    };

    enum class OPTION_TYPE { HELP, INPUT, OUTPUT, COMMAND, PASSWORD };

    bool ParseAndCheckForExit(int argc, char *argv[]);

    COMMAND_TYPE GetCommand() const { return command_; }
    std::string GetInputFile() const { return inputFile_; }
    std::string GetOutputFile() const { return outputFile_; }
    std::string GetPassword() const { return password_; }

private:
    COMMAND_TYPE command_;
    const std::unordered_map<std::string_view, COMMAND_TYPE> commandMapping_ = {
        {"encrypt", ProgramOptions::COMMAND_TYPE::ENCRYPT},
        {"decrypt", ProgramOptions::COMMAND_TYPE::DECRYPT},
        {"checksum", ProgramOptions::COMMAND_TYPE::CHECKSUM},

    };
    const std::unordered_map<std::string_view, OPTION_TYPE> optionsMapping_ = {
        {"help,h", ProgramOptions::OPTION_TYPE::HELP},       
        {"input,i", ProgramOptions::OPTION_TYPE::INPUT},
        {"output,o", ProgramOptions::OPTION_TYPE::OUTPUT},   
        {"command,c", ProgramOptions::OPTION_TYPE::COMMAND},
        {"password,p", ProgramOptions::OPTION_TYPE::PASSWORD},
    };

    std::string inputFile_;
    std::string outputFile_;
    std::string password_;

    boost::program_options::options_description desc_;
};

}  // namespace CryptoGuard
