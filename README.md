# SafeDrop - File Sharing and Messaging Made Securely!

## Description

This cloud computing project is a web application built with React, TypeScript, and Vite. It offers a secure and responsive user experience for group creation, file sharing, and messaging. The application uses Amazon Web Services (AWS) for its robust backend capabilities.

Tech Stack:
* React
* TypeScript
* Vite

Additional Technologies For This Project:
* AWS Gateway, Lambda, S3, KMS, DynamoDB, Cloudwatch, IAM Policies
* HTML
* CSS (Tailwind CSS)
* Python
* JavaScript 

## Members and Their Respective Roles

1. Tien Cao - Back-End Developer & Cloud Computing Developer
2. Caitlin Chau - Front-End Developer
3. Justin Ramirez - Front-End Developer
4. Windly Nguyen - Project Manager & Front-End Developer

## Installation Instructions

1. Clone the repository or download all files:
```bash
  git clone <https://github.com/tcdev1545347/frontend>
```

2. With the Node.js terminal, install the dependencies:
```bash
  npm install
```

3. Run the server or project:
```bash
  npm run dev
```

# AWS Lambda Functions for Backend Services

This repository contains a collection of AWS Lambda functions designed to provide backend services for a web application, including user authentication, real-time messaging, and secure file sharing.

## Overview

The system utilizes several AWS services:

* **AWS Lambda:** Hosts the serverless function code.
* **Amazon API Gateway:** Provides RESTful endpoints for HTTP requests and WebSocket connections.
* **Amazon DynamoDB:** Used for storing user data, group information, messages, and WebSocket connection details.
* **Amazon S3:** Stores encrypted files for the file sharing feature.
* **AWS Key Management Service (KMS):** Manages encryption keys for securing files in S3.

## Functions

Here's a breakdown of each Lambda function:

### 1. `authorizerLambda.py`

* **Purpose:** Acts as a custom authorizer for API Gateway. It validates JSON Web Tokens (JWT) provided in the `Authorization` header of incoming requests.
* **Logic:**
   * Extracts the JWT from the request header.
   * Decodes the token (without signature verification initially) to get the username.
   * Looks up the user in the DynamoDB user table.
   * If the user exists, it verifies the JWT signature using a shared secret.
   * If valid, it generates an IAM policy allowing access to the requested API Gateway resources, passing user attributes in the context.
   * If invalid or the user doesn't exist, it generates a deny policy.
   * Allows requests with specific `Content-Type` headers (e.g., for binary uploads) to pass through without a token, using a generic principal ID.
* **Trigger:** API Gateway Custom Authorizer (TOKEN type).

### 2. `loginLambda.py`

* **Purpose:** Handles user registration, login, and token verification via HTTP requests.
* **Endpoints:**
   * `POST /register`: Creates a new user entry in the DynamoDB user table after hashing the password.
   * `POST /login`: Verifies user credentials (username and password) against the DynamoDB table. If successful, generates and returns a JWT.
   * `POST /verify`: Verifies the validity and signature of a provided JWT.
   * `GET /health`: A simple health check endpoint.
* **Trigger:** API Gateway (HTTP API or REST API).

### 3. `fileshareLambda.py`

* **Purpose:** Manages secure, group-based file sharing using S3 and KMS encryption.
* **Endpoints:**
   * `PUT /upload/{groupId}/{filename}`: Uploads a file. Encrypts the file using a KMS-generated data key, stores the encrypted file in S3 under a group-specific prefix, and saves the encrypted data key in the S3 object metadata. Requires user authentication and group membership verification.
   * `POST /decrypt`: Decrypts a specified file. Retrieves the encrypted file and its metadata (including the encrypted data key) from S3. Uses KMS to decrypt the data key (validating the encryption context) and then decrypts the file content. Uploads the decrypted file to a separate `decrypted_files/` prefix in S3. Requires user authentication and group membership verification.
   * `POST /list`: Lists files available to the user within a specific group. It decrypts each file (temporarily) to ensure access and generates pre-signed S3 URLs for downloading the *decrypted* versions of the files. Requires user authentication and group membership verification.
* **Trigger:** API Gateway (HTTP API or REST API).
* **Dependencies:** `PyCryptodome` (for AES encryption).

### 4. `messengerLambda.py`

* **Purpose:** Handles group management and message retrieval via HTTP requests for a chat application.
* **Endpoints:**
   * `POST /messages/role` (Note: Path seems slightly misnamed, likely intended for `/messages/get` or similar): Retrieves messages for a specific group. Requires user authentication and group membership verification.
   * `POST /messages`: Sends a message to a specific group. Stores the message details (sender, group, text, timestamp) in DynamoDB. Requires user authentication and group membership verification.
   * `POST /groups/create`: Handles group creation or deletion based on the action field in the request body.
   * `POST /groups/invite`: Handles inviting or removing users based on the action field in the request body. Requires the requesting user to be in the group's admins list.
   * `POST /groups/user`: Retrieves a list of groups a specific user is a member of.
* **Trigger:** API Gateway (HTTP API or REST API).

### 5. `websocketmessage.py`

* **Purpose:** Manages WebSocket connections and real-time message broadcasting for the chat application.
* **WebSocket Routes:**
   * `$connect`: Handles new client connections. Verifies the JWT provided as a query parameter (`?token=...`). Stores the `connectionId`, `username`, and the list of groups the user is a member of in a DynamoDB connections table.
   * `$disconnect`: Handles client disconnections. Removes the connection details from the DynamoDB connections table.
   * `sendmessage`: Handles incoming messages from connected clients. Verifies the user is a member of the target group. Stores the message in the messages DynamoDB table. Retrieves all active connections for users within that group from the connections table and broadcasts the message to them via the API Gateway Management API.
* **Trigger:** API Gateway (WebSocket API).

## Dependencies

* **AWS SDK for Python (Boto3):** `boto3`
* **JSON Web Token:** `PyJWT`
* **Password Hashing:** `bcrypt`
* **Cryptography (for `fileshareLambda`):** `pycryptodomex`

Install dependencies using pip:
```bash
pip install boto3 PyJWT bcrypt pycryptodomex requests -t .
# Zip the contents of the directory for Lambda deployment

(Note: requests might not be strictly required by these specific functions but is often useful)
Environment Variables
The following environment variables need to be configured for the Lambda functions:
* JWT_SECRET: (Required by authorizerLambda, loginLambda, fileshareLambda, messengerLambda, websocketmessage) The secret key used to sign and verify JWTs. MUST be kept secure and consistent across these functions.
* DYNAMODB_TABLE / DYNAMODB_TABLE_NAME:
   * authorizerLambda: Name of the DynamoDB table storing user profiles (e.g., board-users). Default: board-users.
   * loginLambda: Name of the DynamoDB table storing user profiles.
   * messengerLambda: Name of the DynamoDB table storing chat messages.
   * websocketmessage: Name of the DynamoDB table storing chat messages.
* GROUPS_TABLE_NAME: (Required by fileshareLambda, messengerLambda, websocketmessage) Name of the DynamoDB table storing group information (ID, name, members, admins).
* CONNECTIONS_TABLE_NAME: (Required by websocketmessage) Name of the DynamoDB table storing active WebSocket connection IDs and associated usernames/groups.
* S3_BUCKET_NAME: (Required by fileshareLambda) Name of the S3 bucket used for storing encrypted files.
* KMS_KEY_ID: (Required by fileshareLambda) The ARN or Alias ARN of the AWS KMS key used for generating and decrypting data keys.
* API_GATEWAY_ENDPOINT: (Required by websocketmessage) The endpoint URL for the API Gateway Management API, used to send messages back to connected WebSocket clients (e.g., https://{api-id}.execute-api.{region}.amazonaws.com/{stage}).
* AWS_REGION: (Optional, usually inferred) The AWS region where the services are deployed (e.g., us-east-1).

Setup & Deployment Notes
1. Create DynamoDB Tables: Set up the required DynamoDB tables (users, groups, messages, connections) with appropriate primary keys (e.g., username, groupID, messageId, connectionId). Ensure correct key schemas and data types.
2. Create S3 Bucket: Create the S3 bucket for file storage. Configure bucket policies and CORS if necessary.
3. Create KMS Key: Create a symmetric KMS key for envelope encryption. Ensure the Lambda execution roles have permissions to use this key (kms:GenerateDataKey, kms:Decrypt).
4. Configure API Gateway:
   * Set up REST/HTTP endpoints for loginLambda, fileshareLambda, and messengerLambda.
   * Configure the custom authorizer (authorizerLambda) and apply it to relevant API Gateway methods/routes.
   * Set up a WebSocket API for websocketmessage, configuring the $connect, $disconnect, and sendmessage routes.
5. Set Environment Variables: Configure all required environment variables for each Lambda function.
6. IAM Permissions: Ensure the Lambda execution roles have the necessary