#include "cmd_options.h"
#include <gtest/gtest.h>



class ProgramOptionsTest : public ::testing::Test {
protected:
    CryptoGuard::ProgramOptions options;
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
TEST_F(ProgramOptionsTest, testEncrypt) {
    ExecuteParse({"./CryptoGuard", "-i", "input.txt", "-c", "encrypt"});
    EXPECT_EQ(options.GetInputFile(), "input.txt");
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT);
};
TEST_F(ProgramOptionsTest, testDecrypt) {
    ExecuteParse({"./CryptoGuard", "--input", "inputfile.txt", "-c", "decrypt"});
    EXPECT_EQ(options.GetInputFile(), "inputfile.txt");
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT);
};
TEST_F(ProgramOptionsTest, testChecksum) {
    ExecuteParse({"./CryptoGuard", "--input", "inputfile.txt", "-c", "checksum"});
    EXPECT_EQ(options.GetInputFile(), "inputfile.txt");
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::CHECKSUM);
};
TEST_F(ProgramOptionsTest, testInpOutpfiles) {
    ExecuteParse({"./CryptoGuard", "--input", "inputfile.txt","--output", 
        "outfile.txt", "--command", "encrypt", "password","ksd67l_df8@SDss"});
    EXPECT_EQ(options.GetOutputFile(), "outfile.txt");
    EXPECT_EQ(options.GetInputFile(), "inputfile.txt");
    EXPECT_EQ(options.GetPassword(), "ksd67l_df8@SDss");
    EXPECT_EQ(options.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT);
};

TEST_F(ProgramOptionsTest, testHelp) {

    std::stringstream buffer;                  // Переменная, куда запишется вывод
    std::streambuf* oldCout = std::cout.rdbuf(); // Сохраняем указатель на реальный экран
    std::cout.rdbuf(buffer.rdbuf());            // Перенаправляем std::cout в наш буфер
    // 3. Вызываем тестируемый метод (теперь std::cout пишет в buffer)
    ExecuteParse({"./CryptoGuard", "--help"});
    // 4. ВОЗВРАЩАЕМ ВСЁ КАК БЫЛО (Обязательно! Иначе GTest не сможет печатать отчеты)
    std::cout.rdbuf(oldCout);
    // 5. ПРОВЕРКА: Получаем строку и ищем в ней ключевые слова справки
    std::string output = buffer.str();
    EXPECT_FALSE(output.empty());
    EXPECT_NE(output.find("--command"), std::string::npos);
    EXPECT_NE(output.find("--input"), std::string::npos);
};

//Exceptions

TEST_F(ProgramOptionsTest, testExcept1) {
    EXPECT_THROW(ExecuteParse({"./CryptoGuard", "--incct", "inputfile.txt","--input", 
        "outfile.txt", "--command", "encrypt", "password","ksd67l_df8@SDss"}),
        std::runtime_error);
    };

TEST_F(ProgramOptionsTest, testExcept2) {    
    EXPECT_THROW(ExecuteParse({"./CryptoGuard", "--input", "inputfile.txt","--input", 
        "outfile.txt", "--command", "encrypt", "password"}),
        std::runtime_error);
};
    


