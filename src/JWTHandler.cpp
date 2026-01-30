#include <iostream>
#include <string>
#include <vector>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <nlohmann/json.hpp>
#include <chrono>
#include "JWTHandler.hpp"
#include <cstdlib>

static const std::string base64_chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789+/";

using json = nlohmann::json;

//implementation for construction

JWTHandler::JWTHandler() {
    const char* env_key = std::getenv("JWT_SECRET");

    if(env_key != nullptr){
        secret_key = std::string(env_key);
    }
    else{
        std::cerr << "WARNING JWT_SECRET ENVIRONMENT VARIABLE NOT SET! USING DEFAUTL " << std::endl;
        secret_key = "default_password";
    }
}

std::vector<std::string> JWTHandler::splitToken (std::string & token, char delimeter){
    std::vector<std::string> tokenArr;
    std::string temp;
    for(unsigned int i = 0 ; i < token.size(); i ++){
        if(token.at(i) != delimeter){
            temp += token.at(i);
        }else{
            tokenArr.push_back(temp);
            temp = "";
        }
    }
    tokenArr.push_back(temp);
    return tokenArr;
}
//handle signature

std::string JWTHandler::base64_encode(const unsigned char* data, size_t len) {
    std::string out;
    int val = 0 , valb = -6;
    for(size_t i = 0 ; i < len ; i++){
        val = (val << 8)  + data[i];
        valb += 8;
        while(valb >= 0){
            out.push_back(base64_chars[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if(valb > -6){
        out.push_back(base64_chars[((val << 8) >> (valb + 8)) & 0x3F]);
    }
    while(out.size() % 4){
        out.push_back('=');
    }
    return out;
};
//1. Helper: Base64 Encoding
// use base64UrlEncode because of normal base64 have '=', '+', '/' which can intrupt the url
std::string JWTHandler::base64url_Encode(const std::string& input){
    std::string output = base64_encode(reinterpret_cast<const unsigned char*>(input.c_str()), input.size());
    for(char & c : output){
        if(c == '+') {
            c = '-';
        }
        else if (c == '/'){
            c = '_';
        }
    };
    //remove padding
    while (!output.empty() && output.back() == '='){
        output.pop_back();
    };
    return output;
};

//sign
std::string JWTHandler::sign(const std::string & header , const std::string& payload){
    std::string data = header + "." + payload;
    unsigned char* digest;
    unsigned int len = 32;
    //using open ssl hash the data with secret key
    digest = HMAC(EVP_sha256(), secret_key.c_str(), secret_key.length(), (unsigned char*)data.c_str(), data.length(), NULL, NULL);
    std::string signature(reinterpret_cast<char*>(digest), len);
    return base64url_Encode(signature);
}
//too decode the url
std::string JWTHandler::base64url_decode(const std::string& input){
    std::string base64 = input;
    //convert base64 url -> normal base64
    for(char & c : base64){
        if(c == '-'){
            c = '+';
        }
        else if(c == '_'){
            c = '/';
        }
    }
    //restore padding
    while(base64.size() % 4 != 0 ){
        base64.push_back('=');
    }
    //decode using openssl
    std::string decode;
    decode.resize((base64.size() * 3)/4);
    int len = EVP_DecodeBlock(
        reinterpret_cast<unsigned char*>(&decode[0]),
        reinterpret_cast<const unsigned char*>(base64.data()),
        base64.size()
    );
    if(len < 0){
        return "";
    }
    decode.resize(len);
    return decode;
};

    //generate token

std::string JWTHandler::generateToken(std::string user_id, int expiredIn){
    //create header
    json headerJson;
    headerJson["alg"] = "HS256";
    headerJson["typ"] = "JWT";
    std::string header = base64url_Encode(headerJson.dump());
    //create payload 
    
    std::time_t iat = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::time_t exp = iat + (expiredIn * 3600);
    json payloadJson;
    payloadJson["sub"] = user_id;
    payloadJson["iat"] = iat;
    payloadJson["exp"] = exp;
    std::string payload = base64url_Encode(payloadJson.dump());
    //sign it
    std::string signature = sign(header, payload);
    return header + "." +payload + "." + signature;
}
//verify token
bool JWTHandler::verifyToken (std::string& token, json& payloadOut){

    auto parts = splitToken(const_cast<std::string&>(token), '.');
    if(parts.size() != 3){
        return false;
    }
    std::string header = parts[0];
    std::string payload = parts[1];
    std::string signature = parts[2];
    std::string expectedSignature = sign(header, payload);
    if(signature.size() != expectedSignature.size() ||
        CRYPTO_memcmp(
            signature.data(),
            expectedSignature.data(),
            signature.size()
        )){
            return false;
    }
    //decode payload 
    std::string payloadJsonStr = base64url_decode(payload);
    try{
        payloadOut = json::parse(payloadJsonStr);
    }catch(...){
        return false;
    }
    //iat check
    if(payloadOut.contains("iat")){
        long now = std::chrono::system_clock::to_time_t(
            std::chrono::system_clock::now()
        );
        if(payloadOut["iat"].get<long>() >  now){
            return false;
        }
    }
    //exp check
    if(payloadOut.contains("exp")){
        long now = std::chrono::system_clock::to_time_t(
            std::chrono::system_clock::now()
        );
        if(payloadOut["exp"].get<long>() < now){
            return false;
        }
    }
    return true;
}

