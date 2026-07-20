#include "cmd_options.h"
#include <gtest/gtest.h>



class ProgramOptionsTest : public ::testing::Test {
protected:
    CryptoGuard::ProgramOptions options;
    // Универсальный метод-помощник для запуска парсинга одной строкой
    void ExecuteParse(const std::vector<std::string>& args) {
        std::vector<char*> argv;
        argv.reserve(args.size());
        
        for (const auto& arg : args) {
            argv.push_back(const_cast<char*>(arg.data()));
        }

        options.Parse(static_cast<int>(argv.size()), argv.data());
    }
};

//TEST(TestComponentName, SimpleCheck) { 
TEST_F(ProgramOptionsTest, HandleValidInput) {

    ExecuteParse({"./CryptoGuard", "-i", "input.txt", "-c", "encrypt"});
    EXPECT_EQ(options.GetInputFile(), "input.txt");
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT);
    
    ExecuteParse({"./CryptoGuard", "--input", "inputfile.txt", "-c", "decrypt"});
    EXPECT_EQ(options.GetOutputFile(), "inputfile.txt");
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT);

    ExecuteParse({"./CryptoGuard", "--input", "inputfile.txt", "-c", "checksum"});
    EXPECT_EQ(options.GetOutputFile(), "inputfile.txt");
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::CHECKSUM);

    
    EXPECT_THROW(options.Parse(argc, const_cast<char**>(argv2)),std::runtime_error);

    

}
