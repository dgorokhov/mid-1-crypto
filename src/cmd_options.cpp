#include <iostream>
#include "cmd_options.h"
#include <boost/program_options/options_description.hpp>

namespace CryptoGuard {

ProgramOptions::ProgramOptions() : desc_("Allowed options:") {

    desc_.add_options()
        ("help,h", "Lists available options.")
        ("command,c", boost::program_options::value<std::string>(),"\tAction type: 'encrypt' | 'decrypt' | 'checksum'.")
        ("input,i", boost::program_options::value<std::string>(), "\tInput file name to be processed.")
        ("output,o", boost::program_options::value<std::string>(), "\tOutput file name to be processed.")
        ("password,p", boost::program_options::value<std::string>(), "\tPassword (for 'encrypt'/'decrypt' only).");
}

ProgramOptions::~ProgramOptions() = default;

bool ProgramOptions::ParseAndCheckForExit(int argc, char *argv[]) {

    bool quickExit = true;

    namespace po = boost::program_options;
    po::variables_map vm;

    //аргументы синтаксически неверны — сразу падаем
    po::store(po::parse_command_line(argc, argv, desc_), vm);
    po::notify(vm);

    if (vm.empty() || vm.count("help")) {
        std::cout << "................................................................\n"
                     "...................... Crypto Guard ............................\n"
                     " simple utility for encryption/decryption/checksumming files,\n"
                     " designed by <518k> exclusively for Yandex company (c) in 2026.\n" 
                     "................................................................\n"
                     << desc_ << "\n";
        return quickExit; 
    }
    quickExit=false;

    if (!vm.count("command")) {
        throw std::runtime_error("Required option '--command' is missing.");
    }

    std::string cmdStr = vm["command"].as<std::string>();
    auto cmdIt = commandMapping_.find(cmdStr);
    
    if (cmdIt == commandMapping_.end()) {
        throw std::runtime_error("Command 'encrypt', 'decrypt', or 'checksum' is missing.");
    }
    
    command_ = cmdIt->second;
    if (!vm.count("input")) {
        throw std::runtime_error("Required option '--input' is missing.");
    }
    inputFile_ = vm["input"].as<std::string>();

    if (command_ == COMMAND_TYPE::CHECKSUM) {
        return quickExit; 
    }
	
    if (!vm.count("output")) {
        throw std::runtime_error("Required option '--output' is missing!");
    }
    outputFile_ = vm["output"].as<std::string>();

    if (!vm.count("password")) {
        throw std::runtime_error("Required option '--password' is missing!");
    }
    password_ = vm["password"].as<std::string>();
    return quickExit;
}

  // namespace CryptoGuard
}