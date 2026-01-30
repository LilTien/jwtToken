#include "crow_all.h"
#include <nlohmann/json.hpp>
#include "JWTHandler.hpp"
#include <string>


using json = nlohmann::json;

int main(){
    JWTHandler jwt;

    crow::SimpleApp app;

    CROW_ROUTE(app, "/hello")
    ([](){
        json payload ;

        payload["hello"] = 
        "hello";
        crow::response res;
        res.body = payload.dump();
        return res;
    });

    CROW_ROUTE(app, "/generate-token").methods(crow::HTTPMethod::POST)
    ([&jwt](const crow::request& req){
        //parse incomming JSON body
        auto body = crow::json::load(req.body);

        //validate json if it's contains user id
        if(!body || !body.has("user_id")){
            return crow::response(400, "Invalid JSON or missing user_id");
        }

        std::string user_id = body["user_id"].s();

        //2. handle optional expiry time

        int expiry = 1;
        if(body.has("expiredIn")){
            expiry = body["expiredIn"].i();
        }

        //generate the token 
        std::string token = jwt.generateToken(user_id, expiry);

        //return the response 
        json responseBody;
        responseBody["status"] = "success";
        responseBody["token"] = token;

        return crow::response(200, responseBody.dump());
    });

    app.bindaddr("0.0.0.0").port(8080).multithreaded().run();
}