# SecureShield .NET Middleware

A lightweight, regex-based Web Application Firewall (WAF) simulation built with **.NET 8**. This project demonstrates how to intercept HTTP requests to detect and block common web vulnerabilities like **SQL Injection (SQLi)** and **Cross-Site Scripting (XSS)**.

## Key Features
- **Payload Inspection:** Scans URL parameters and Request Body for malicious patterns.
- **Custom Security Middleware:** Integrated into the ASP.NET Core request pipeline.
- **Security Logging:** Logs suspicious activities with IP addresses.
- **PoC Implementation:** Designed for educational purposes in Cyber Security.

## How It Works
The middleware sits between the client and the API controllers. It uses optimized Regular Expressions (Regex) to flag common attack vectors before they reach the business logic.

## Setup
1. Clone the repo.
2. Run `dotnet run`.
3. Test with a malicious query: `http://localhost:5000/?id=1' OR '1'='1'`.