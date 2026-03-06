# ExpatEase

ExpatEase is a microservices-based platform developed to support expatriates through complaint handling, agency interaction, and group communication features. The project serves as a security-focused demonstration platform that presents both insecure and secure implementations to illustrate common vulnerabilities and corresponding mitigation strategies in distributed systems.

## Project Purpose

The main objective of ExpatEase is to demonstrate how security can be progressively integrated into a microservices architecture. The project includes examples of:

* insecure code implementations for security analysis
* secure code implementations using recommended best practices
* JWT-based authentication and authorization
* role-based access control across services
* secure API communication
* containerized deployment and orchestration

## Architecture

The platform consists of multiple independent microservices communicating through secured service interactions.

Main components include:

* Login Service
* Complaint Service
* Agencies Service
* Admin Service
* Communities Service
* Register Service
* Translators Service

## Security Demonstration

The repository contains both insecure and secure implementations to demonstrate:

* restricted user capabilities
* secure communication for client interactions
* decentralized role verification inside services
* secured API endpoints
* isolated deployment using containers and orchestration

## Deployment Stack

The project uses:

* Docker for containerized service deployment
* Kubernetes for orchestration and service isolation
* NGINX as reverse proxy and traffic routing layer

## Technologies Used

* Spring Boot
* Spring Security
* JWT
* Thymeleaf
* MongoDB
* WebSocket
* Docker
* Kubernetes
* NGINX
* Cloudflare

## Configuration Notice

For demonstration purposes, the file `expat-ease-secure.yaml` is included in the repository.

Sensitive values such as:

* passwords
* secret keys
* tokens
* private configuration values

have been replaced with placeholder values such as:

`password`

This ensures that no real credentials are exposed in the public repository.

Only the application.properties file of the register-service is included in the repository. It should be used as an example for configuring the remaining services. The application.properties files for other services must be created manually with the required environment-specific values before execution.

## Important Note

Before running the project:

* replace placeholder values in configuration files

* add the required application.properties files for each service

* provide valid local or deployment-specific credentials

## Academic Context

This project was developed as part of a thesis focusing on secure microservices architecture and practical security implementation in distributed applications.
