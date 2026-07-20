#include "cmd_options.h"
#include <boost/program_options/options_description.hpp>

namespace CryptoGuard {

ProgramOptions::ProgramOptions() : desc_("Allowed options") {

    desc_.add_options()
        ("help,h", "Lists available options.")
        ("command,c", boost::program_options::value<std::string>(),"Action type: encrypt|decrypt|checksum.")
        ("input,i", boost::program_options::value<std::string>(), "Input file name to be processed.")
        ("output,o", boost::program_options::value<std::string>(), "Output file name for results.")
        ("password,p", boost::program_options::value<std::string>(), "Password for encryption/decryption.");
}

ProgramOptions::~ProgramOptions() = default;

void ProgramOptions::Parse(int argc, char *argv[]) {

 // Используем алиас локально, чтобы не загрязнять заголовочный файл
    namespace po = boost::program_options;
    po::variables_map vm;

    // Шаг 1: Базовый парсинг. Если аргументы синтаксически неверны — сразу падаем
    po::store(po::parse_command_line(argc, argv, desc_), vm);
    po::notify(vm);

    // Шаг 2: Проверка флага HELP (самый высокий приоритет)
    if (vm.count("help")) {
        //std::print(cout<< desc_ << "\n";
        std::print(desc_);
        return; 
    }

    // Шаг 3: Валидация опции COMMAND
    if (!vm.count("command")) {
        throw std::runtime_error("Required option '--command' is missing.");
    }

    std::string cmdStr = vm["command"].as<std::string>();
    auto cmdIt = commandMapping_.find(cmdStr);
    
    if (cmdIt == commandMapping_.end()) {
        throw std::runtime_error("Invalid command value. Expected 'encrypt', 'decrypt', or 'checksum'.");
    }
    command_ = cmdIt->second; // Безопасно сохраняем распарсенный enum

    // Шаг 4: Валидация опции INPUT (нужна для всех команд)
    if (!vm.count("input")) {
        throw std::runtime_error("Required option '--input' is missing.");
    }
    inputFile_ = vm["input"].as<std::string>();

    // Шаг 5: Проверки, специфичные для шифрования/дешифрования
    if (command_ == COMMAND_TYPE::CHECKSUM) {
        return; // Для чексуммы вывод и пароль не нужны — досрочно выходим с успехом
    }
	
    // Сюда дойдет код ТОЛЬКО для ENCRYPT и DECRYPT. Никаких вложенных 'if'!
    if (!vm.count("output")) {
        throw std::runtime_error("Required option '--output' is missing!");
    }
    outputFile_ = vm["output"].as<std::string>();

    if (!vm.count("password")) {
        throw std::runtime_error("Required option '--password' is missing!");
    }
    password_ = vm["password"].as<std::string>();
} 

}  // namespace CryptoGuard
