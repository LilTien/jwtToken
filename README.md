# C++ JWT Handler with Crow Framework

A high-performance, lightweight JWT (JSON Web Token) implementation built with **C++17**, **OpenSSL**, and the **Crow** web framework. This project demonstrates a secure way to generate and verify HS256 tokens in a microservice environment.

## Features
- HS256 Signature: Secure token signing using OpenSSL's HMAC-SHA256.

- Base64URL Encoding: Fully compliant URL-safe encoding/decoding logic.

- Payload Management: Integrated with nlohmann/json for easy data handling.

- Environment Variable Support: Secret keys are managed outside the source code for maximum security.

## Project Structure
.
├── include/           # Header files (.hpp)
├── src/               # Source files (.cpp)
├── bin/               # Compiled executables (Generated)
├── Makefile           # Build automation script
└── README.md          # Project documentation

## Prerequisites & Dependencies

Before building, ensure you have a C++ compiler (g++) and the following libraries installed:

Guid to install g++ at: https://gist.github.com/ahmednawazkhan/4da8acbdafe0798527874b0f00f16e45

1. **OpenSSL**: For cryptography and HMAC signing.
2. **nlohmann/json** : For JSON parsing/dumping.
3. **Crow** : C++ Micro-framework for web services.

### How to install dependecies

#### On Ubuntu/Debian

```bash
sudo apt update
sudo apt install build-essential libssl-dev nlohmann-json3-dev
```

#### Using vcpkg (Recommended for Cross Platform)

```bash
./vcpkg/vcpkg install openssl nlohmann-json
```

## Installation & Building

### 1. Clone the repository

```bash
git clone https://github.com/LilTien/jwtToken.git
cd jwtToken
```

### 2. Building the project using the Makefile
```bash
make run
```

### Running manually (Optional)
```bash
export JWT_SECRET="your_super_secret_key"
./bin/my_app
```

## Api Endpoint
- GET /generate-token