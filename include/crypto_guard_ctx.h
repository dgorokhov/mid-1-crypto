#pragma once

#include <string>
#include <experimental/propagate_const>
#include <memory>

namespace CryptoGuard {

class CryptoGuardCtx {
public:
    CryptoGuardCtx();
    ~CryptoGuardCtx();

    CryptoGuardCtx(const CryptoGuardCtx &) = delete;
    CryptoGuardCtx &operator=(const CryptoGuardCtx &) = delete;

    CryptoGuardCtx(CryptoGuardCtx &&) noexcept ;
    CryptoGuardCtx &operator=(CryptoGuardCtx &&) noexcept ;
    
    // API
    void EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string password);
    void DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string password);
    std::string CalculateChecksum(std::iostream &inStream) { return "NOT_IMPLEMENTED"; }

private:
    class Impl;
    //Impl *pImpl_;
    std::experimental::propagate_const<std::unique_ptr<Impl>> pImpl_;
};

} 


