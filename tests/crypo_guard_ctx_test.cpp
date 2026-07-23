#include <gtest/gtest.h>
#include <crypto_guard_ctx.h>
#include <sstream>
#include <stdexcept>
#include <string>

////////////////////////////////////////////////////////////////////////////
///TESTING Crypto Guard
////////////////////////////////////////////////////////////////////////////

///////////////////////////////////////////////////////////////////////////
///EncryptTest
///////////////////////////////////////////////////////////////////////////
// 1
TEST(EncryptTest, EmptyStream) {
    // 1. Готовим исходные данные и пароль
    // echo -n "" | openssl enc -aes-256-cbc -S 3132333435363738 -k 'M_ysword123' -pbkdf2 | hexdump -v -e '/1 "0x%02X, "'  | sed 's/, $//'
    std::string password = "M_ysword123";
    std::string plainText = ""; // Исходный текст

    // 2. Создаем потоки как полноценные std::iostream объекты
    // Буфер ввода инициализируем исходным текстом
    std::stringstream fileIn(plainText, std::ios::binary | std::ios::in | std::ios::out);
    // Буфер вывода для зашифрованных данных
    std::stringstream fileOut(std::ios::binary | std::ios::in | std::ios::out);

    // Ожидаемый эталонный массив байт (сгенерированный OpenSSL AES-256-CBC с солью/дополнением)
    // Вставьте сюда байты, которые выдаст ваша рабочая функция или консольный OpenSSL
    std::vector<uint8_t> expectedBytes = {
        0x6F, 0xC2, 0x8F, 0x59, 0x9B, 0xC3, 0x19, 0x5D,
        0x33, 0x22, 0xF1, 0x50, 0xE6, 0x1F, 0x8D, 0x30
    };

    CryptoGuard::CryptoGuardCtx guard;

    // 3. Вызываем шифрование (передаем stringstream в качестве std::iostream&)
    guard.EncryptFile(fileIn, fileOut, password);

    // Извлекаем получившиеся байты из потока для сравнения
    std::string outStr = fileOut.str();
    std::vector<uint8_t> actualBytes(outStr.begin(), outStr.end());

    // Сверяем массивы байт напрямую. Если структура шифрования нарушена — тест упадет.
    ASSERT_EQ(actualBytes.size(), expectedBytes.size());
    for (size_t i = 0; i < actualBytes.size(); ++i) {
        EXPECT_EQ(actualBytes[i], expectedBytes[i]) << "Различие в байте на позиции " << i;
    }
}
// 2
TEST(EncryptTest, LessThan16Stream) {
    // echo -n "string1" | openssl enc -aes-256-cbc -S 3132333435363738 -k 'M_ysword123' -pbkdf2 | hexdump -v -e '/1 "0x%02X, "'  | sed 's/, $//'
    std::string password = "M_ysword123";
    std::string plainText = "string1"; // Исходный текст
    std::stringstream fileIn(plainText, std::ios::binary | std::ios::in | std::ios::out);
    std::stringstream fileOut(std::ios::binary | std::ios::in | std::ios::out);
    std::vector<uint8_t> expectedBytes = {
        0x4A, 0xEE, 0xAD, 0x7C, 0xBC, 0x9B, 0xA7, 0x84,
        0x4B, 0x70, 0xBD, 0xA8, 0xB4, 0xB0, 0x77, 0x07        
    };

    CryptoGuard::CryptoGuardCtx guard;
    guard.EncryptFile(fileIn, fileOut, password);
    std::string outStr = fileOut.str();
    std::vector<uint8_t> actualBytes(outStr.begin(), outStr.end());
    ASSERT_EQ(actualBytes.size(), expectedBytes.size());
    for (size_t i = 0; i < actualBytes.size(); ++i) {
        EXPECT_EQ(actualBytes[i], expectedBytes[i]) << "Различие в байте на позиции " << i;
    }
}

//3
TEST(EncryptTest, LongStream) {
    //echo -n "РУсскиеНЕ_сдаютсяO~@@#'(AABdfklkelmskleslkemfe)M" | openssl enc -aes-256-cbc -S 3132333435363738
    //  -k 'M_ysword123'  | hexdump -v -e '/1 "0x%02X, "'  | sed 's/, $//'
    std::string password = "M_ysword123";
    std::string plainText =  "РУсскиеНЕ_сдаютсяO~@@#'(AABdfklkelmskleslkemfe)M"; 
    std::stringstream fileIn(plainText, std::ios::binary | std::ios::in | std::ios::out);
    std::stringstream fileOut(std::ios::binary | std::ios::in | std::ios::out);
    std::vector<uint8_t> expectedBytes = {
    0x9F, 0x22, 0xDE, 0xB4, 0x68, 0xFD, 0xFD, 0x53,
    0xD2, 0x41, 0x78, 0xCA, 0x97, 0xF8, 0xF0, 0x45,
    0xCA, 0xB6, 0x46, 0x3D, 0x16, 0x3E, 0xC3, 0x71,
    0xCD, 0x91, 0x98, 0x89, 0x37, 0x4B, 0x65, 0x26,
    0xBF, 0x29, 0x21, 0xD7, 0xCE, 0x9A, 0x92, 0xD6,
    0x34, 0x45, 0x4C, 0x76, 0x4B, 0xEE, 0x48, 0x74, 
    0xD0, 0xEE, 0x53, 0x9D, 0x61, 0x94, 0xD2, 0x65,
    0x9E, 0x4E, 0x0A, 0x1C, 0xA9, 0x18, 0x80, 0xCB,
    0x02, 0x43, 0xA9, 0xC3, 0xA2, 0xE3, 0x0D, 0x5A,
    0x70, 0x08, 0xCD, 0x9F, 0x4D, 0x74, 0x9B, 0x7F
    };

    CryptoGuard::CryptoGuardCtx guard;
    guard.EncryptFile(fileIn, fileOut, password);
    std::string outStr = fileOut.str();
    std::vector<uint8_t> actualBytes(outStr.begin(), outStr.end());
    ASSERT_EQ(actualBytes.size(), expectedBytes.size());
    for (size_t i = 0; i < actualBytes.size(); ++i) {
        EXPECT_EQ(actualBytes[i], expectedBytes[i]) << "Различие в байте на позиции " << i;
    }
}

//4
TEST(EncryptTest, ReadErrorThrows) {
    std::string password = "M_ysword123";
    std::string plainText = "string1"; // Исходный текст для шифрования

    std::stringstream fileIn(std::ios::binary | std::ios::in | std::ios::out);
    std::stringstream fileOut(std::ios::binary | std::ios::in | std::ios::out);

    fileIn << plainText;
    fileIn.seekg(0, std::ios::beg);

    // диск "отвалился"
    fileIn.setstate(std::ios::badbit);

    CryptoGuard::CryptoGuardCtx guard;

    EXPECT_THROW({
        guard.EncryptFile(fileIn, fileOut, password);
    }, std::runtime_error);
}


///////////////////////////////////////////////////////////////////////////
///DecryptTest
///////////////////////////////////////////////////////////////////////////
// 1
TEST(DecryptTest, Less16Stream) {
    // Входные параметры для теста
    std::string password = "M_ysword123";
    std::string expectedPlainText = "string1"; // Ожидаемый результат дешифрования

    // Исходные зашифрованные байты, которые выдает ваша C++ программа (с учетом разворота пар)
    std::vector<uint8_t> encryptedBytes = {
        0x4A, 0xEE, 0xAD, 0x7C, 0xBC, 0x9B, 0xA7, 0x84,
        0x4B, 0x70, 0xBD, 0xA8, 0xB4, 0xB0, 0x77, 0x07        
    };

    // 1. Создаем потоки в памяти
    std::stringstream fileIn(std::ios::binary | std::ios::in | std::ios::out);
    std::stringstream fileOut(std::ios::binary | std::ios::in | std::ios::out);

    // 2. Наполняем входной поток сырыми зашифрованными байтами
    fileIn.write(reinterpret_cast<const char*>(encryptedBytes.data()), encryptedBytes.size());
    // Обязательно сбрасываем курсор чтения в начало потока, чтобы метод DecryptFile читал с нуля
    fileIn.seekg(0, std::ios::beg);

    // 3. Вызываем исключительно метод дешифрования
    CryptoGuard::CryptoGuardCtx guard;
    guard.DecryptFile(fileIn, fileOut, password);

    // 4. Достаем расшифрованный текст из выходного потока
    std::string actualPlainText = fileOut.str();

    // 5. Проверяем, что текст совпал с исходным "string1"
    EXPECT_EQ(actualPlainText, expectedPlainText);
}

// 2
TEST(DecryptTest, LastBlockCorruptedThrows) {
    std::string password = "M_ysword123";

    // Исходный валидный шифротекст программы
    std::vector<uint8_t> corruptedBytes = {
    0x9F, 0x22, 0xDE, 0xB4, 0x68, 0xFD, 0xFD, 0x53,
    0xD2, 0x41, 0x78, 0xCA, 0x97, 0xF8, 0xF0, 0x45,
    0xCA, 0xB6, 0x46, 0x3D, 0x16, 0x3E, 0xC3, 0x71,
    0xCD, 0x91, 0x98, 0x89, 0x37, 0x4B, 0x65, 0x26,
    0xBF, 0x29, 0x21, 0xD7, 0xCE, 0x9A, 0x92, 0xD6,
    0x34, 0x45, 0x4C, 0x76, 0x4B, 0xEE, 0x48, 0x74, 
    0xD0, 0xEE, 0x53, 0x9D, 0x61, 0x94, 0xD2, 0x65,
    0x9E, 0x4E, 0x0A, 0x1C, 0xA9, 0x18, 0x80, 0xCB,
    0x02, 0x43, 0xA9, 0xC3, 0xA2, 0xE3, 0x0D, 0x5A,
    0x70, 0x08, 0xCD, 0x9F, 0x4D, 0x74, 0x9B, 0x7F
    };

    // НАМЕРЕННО ПОРТИМ ДАННЫЕ в последнем блоке:
    corruptedBytes[73] = 0xd1; 

    std::stringstream fileIn(std::ios::binary | std::ios::in | std::ios::out);
    std::stringstream fileOut(std::ios::binary | std::ios::in | std::ios::out);

    fileIn.write(reinterpret_cast<const char*>(corruptedBytes.data()), corruptedBytes.size());
    fileIn.seekg(0, std::ios::beg);

    CryptoGuard::CryptoGuardCtx guard;

    // Проверяем, что метод выбрасывает std::runtime_error при повреждении структуры файла
    EXPECT_THROW({
                    guard.DecryptFile(fileIn, fileOut, password);
                 }, std::runtime_error);
}

// 3
TEST(DecryptTest, LastBlockShorterThrows) {
    std::string password = "M_ysword123";

    // Исходный валидный шифротекст программы
    std::vector<uint8_t> corruptedBytes = {
    0x9F, 0x22, 0xDE, 0xB4, 0x68, 0xFD, 0xFD, 0x53,
    0xD2, 0x41, 0x78, 0xCA, 0x97, 0xF8, 0xF0, 0x45,
    0xCA, 0xB6, 0x46, 0x3D, 0x16, 0x3E, 0xC3, 0x71,
    0xCD, 0x91, 0x98, 0x89, 0x37, 0x4B, 0x65, 0x26,
    0xBF, 0x29, 0x21, 0xD7, 0xCE, 0x9A, 0x92, 0xD6,
    0x34, 0x45, 0x4C, 0x76, 0x4B, 0xEE, 0x48, 0x74, 
    0xD0, 0xEE, 0x53, 0x9D, 0x61, 0x94, 0xD2, 0x65,
    0x9E, 0x4E, 0x0A, 0x1C, 0xA9, 0x18, 0x80, 0xCB,
    0x02, 0x43, 0xA9, 0xC3
    };

    // НАМЕРЕННО ПОРТИМ ДАННЫЕ в последнем блоке: последний блок неполный


    std::stringstream fileIn(std::ios::binary | std::ios::in | std::ios::out);
    std::stringstream fileOut(std::ios::binary | std::ios::in | std::ios::out);

    fileIn.write(reinterpret_cast<const char*>(corruptedBytes.data()), corruptedBytes.size());
    fileIn.seekg(0, std::ios::beg);

    CryptoGuard::CryptoGuardCtx guard;

    // Проверяем, что метод выбрасывает std::runtime_error при повреждении структуры файла
    EXPECT_THROW({
                    guard.DecryptFile(fileIn, fileOut, password);
                 }, std::runtime_error);
}

// 4
TEST(DecryptTest, WrongPasswordThrows) {

    //ЗАВЕДОМО НЕВЕРНЫЙ пароль
    std::string wrongPassword = "erwew33";
    std::vector<uint8_t> validCipherBytes = {
        0x4A, 0xEE, 0xAD, 0x7C, 0xBC, 0x9B, 0xA7, 0x84,
        0x4B, 0x70, 0xBD, 0xA8, 0xB4, 0xB0, 0x77, 0x07        
    };

    std::stringstream fileIn(std::ios::binary | std::ios::in | std::ios::out);
    std::stringstream fileOut(std::ios::binary | std::ios::in | std::ios::out);

    fileIn.write(reinterpret_cast<const char*>(validCipherBytes.data()), validCipherBytes.size());
    fileIn.seekg(0, std::ios::beg);

    CryptoGuard::CryptoGuardCtx guard;

    // Проверяем, что метод выбрасывает std::runtime_error из-за несовпадения ключей/пароля
    EXPECT_THROW({
        guard.DecryptFile(fileIn, fileOut, wrongPassword);
    }, std::runtime_error);
}


///////////////////////////////////////////////////////////////////////////
///Checksum
///////////////////////////////////////////////////////////////////////////
//1
TEST(ChecksumTest, EmptyStream) {
    //echo -n "string1" | openssl dgst -sha256  | hexdump -v -e '/1 "0x%02X, "' | sed 's/, $//'   
    std::string plainText = ""; // Исходный текст
    std::stringstream fileIn(plainText, std::ios::binary | std::ios::in | std::ios::out);
    CryptoGuard::CryptoGuardCtx guard;
    std::string expected {"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"};
    std::string checksum = guard.CalculateChecksum(fileIn);
    EXPECT_EQ(expected,checksum);
  
}

// 2
TEST(ChecksumTest, String1Stream) {
    //echo -n "string1" | openssl dgst -sha256  | hexdump -v -e '/1 "0x%02X, "' | sed 's/, $//'   
    std::string plainText = "string1"; // Исходный текст
    std::stringstream fileIn(plainText, std::ios::binary | std::ios::in | std::ios::out);
    CryptoGuard::CryptoGuardCtx guard;
    std::string expected {"93fedde43203e0a76172135221b8636313635d7afff96a490ae9066330505d47"};
    std::string checksum = guard.CalculateChecksum(fileIn);
    EXPECT_EQ(expected,checksum);
   
}   

// 3
TEST(ChecksumTest, ClosedInStreamThrows) {
    //echo -n "string1" | openssl dgst -sha256  | hexdump -v -e '/1 "0x%02X, "' | sed 's/, $//'   
    std::string plainText = "string1"; // Исходный текст
    std::stringstream fileIn; //(plainText, std::ios::binary | std::ios::in | std::ios::out);
    // диск "отвалился"
    fileIn.setstate(std::ios::badbit);
    CryptoGuard::CryptoGuardCtx guard;
    //std::string expected {"93fedde43203e0a76172135221b8636313635d7afff96a490ae9066330505d47"};
    EXPECT_THROW(guard.CalculateChecksum(fileIn), std::runtime_error);

   
}
