#pragma once
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

class JWTHandler {
public:
    std::string secret_key ;

    JWTHandler();
    
    std::string generateToken(std::string user_id, int expiredIn = 1);
    bool verifyToken(std::string& token, json& payloadOut);

private:
    std::vector<std::string> splitToken(std::string & token, char delimeter);
    std::string sign(const std::string & header , const std::string& payload);
    std::string base64_encode(const unsigned char* data, size_t len);
    std::string base64url_Encode(const std::string& input);
    std::string base64url_decode(const std::string& input);
};