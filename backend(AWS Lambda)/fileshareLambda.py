import json
import boto3
import os
import jwt
import datetime
import base64
from Crypto.Cipher import AES
from boto3.dynamodb.conditions import Attr

# --- Configuration (Environment Variables) ---
JWT_SECRET = os.environ.get("JWT_SECRET")  
REGION_NAME = os.environ.get("AWS_REGION", "us-east-1")
S3_BUCKET_NAME = os.environ.get("S3_BUCKET_NAME")  
KMS_KEY_ID = os.environ.get("KMS_KEY_ID")  
GROUPS_TABLE_NAME = os.environ.get("GROUPS_TABLE_NAME")  

# --- AWS Clients ---
s3 = boto3.client("s3", region_name=REGION_NAME)
kms = boto3.client("kms", region_name=REGION_NAME)
dynamodb = boto3.resource("dynamodb", region_name=REGION_NAME)  
groups_table = dynamodb.Table(GROUPS_TABLE_NAME)  
# --- Helper Functions ---

def build_response(status_code, body):
    return {
        "statusCode": status_code,
        "headers": {
            "Access-Control-Allow-Origin": "*",
            "Content-Type": "application/json"
        },
        "body": json.dumps(body)
    }

def verify_jwt(token):
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload
    except jwt.ExpiredSignatureError:
        print("Token has expired.")
        return None
    except jwt.InvalidSignatureError:
        print("Invalid token signature.")
        return None
    except jwt.InvalidTokenError as e:
        print(f"Invalid token: {e}")
        return None
    except Exception as e:
        print(f"An unexpected error occurred: {e}")
        return None

def get_user_attributes(event):
    """Extracts user attributes from the JWT in the Authorization header."""
    try:
        auth_header = event.get('headers', {}).get('Authorization') or event.get('headers', {}).get('authorization')
        if not auth_header:
            return None

        if auth_header.startswith('Bearer '):
            token = auth_header[7:]
        else:
            token = auth_header

        user_data = verify_jwt(token)  
        return user_data

    except Exception as e:
        print(f"Error extracting attributes: {e}")
        return None

# --- Route Handlers ---

def upload_file(event, context):
    print(f"Received event: {event}")

    user_attributes = event.get("requestContext", {}).get("authorizer", {})
    print(f"User Attributes (Encryption): {user_attributes}")

    if not user_attributes:
        return build_response(401, {"error": "Unauthorized: Invalid or missing token"})

    try:
        filename = event["pathParameters"]["filename"]
        group_id = event["pathParameters"]["groupId"]
        if not group_id:
            return build_response(400, {"error": "Missing groupId in path"})

        username = user_attributes.get("username")
        if not username:
            return build_response(401, {"error": "Unauthorized: Username not found in token"})

        user_groups = get_user_groups_from_dynamodb(username)
        if group_id not in user_groups:
            return build_response(403, {"error": "Unauthorized: User not a member of this group"})

        if not filename.endswith(".enc"):
            filename += ".enc"

        if event.get("isBase64Encoded", False):
            file_data = base64.b64decode(event["body"])
        else:
            file_data = event["body"]
        if isinstance(file_data, str):
            file_data = file_data.encode('utf-8')

        encryption_context = {"groupId": group_id}  

        print(f"Encryption Context: {encryption_context}")

        response = kms.generate_data_key(
            KeyId=KMS_KEY_ID,
            KeySpec="AES_256",
            EncryptionContext=encryption_context
        )
        plaintext_key = response["Plaintext"]
        encrypted_key = response["CiphertextBlob"]

        cipher = AES.new(plaintext_key, AES.MODE_EAX)
        ciphertext, tag = cipher.encrypt_and_digest(file_data)

        encoded_encrypted_key = base64.b64encode(encrypted_key).decode('utf-8')

        s3_key = f"{group_id}/{filename}"
        s3.put_object(
            Bucket=S3_BUCKET_NAME,
            Key=s3_key,
            Body=base64.b64encode(cipher.nonce + tag + ciphertext),
            Metadata={
                "encrypted_key": encoded_encrypted_key,
                "encryption_group": group_id  
            },
            ContentType=event.get("headers", {}).get("Content-Type", "application/octet-stream")
        )
        return build_response(200, {
            "message": "File uploaded successfully.",
            "encrypted_key": base64.b64encode(encrypted_key).decode('utf-8')
        })

    except Exception as e:
        print(f"An error occurred: {e}")
        return build_response(500, {"message": "Internal Server Error", "error": str(e)})

def generate_presigned_url_helper(filename, group_id, user_attributes):
    try:
        decrypted_object_key = f"decrypted_files/{filename}"
        encrypted_object_key = f"{group_id}/{filename}.enc"  

        s3.head_object(Bucket=S3_BUCKET_NAME, Key=decrypted_object_key)

        encrypted_metadata = s3.head_object(Bucket=S3_BUCKET_NAME, Key=encrypted_object_key)['Metadata']
        encryption_group = encrypted_metadata.get('encryption_group')

        if not encryption_group:
            raise Exception("Encryption group metadata missing.")

        username = user_attributes.get("username")
        user_groups = get_user_groups_from_dynamodb(username)

        if encryption_group not in user_groups:
            raise Exception("User not authorized for this group.")
     
        url = s3.generate_presigned_url(
            'get_object',
            Params={'Bucket': S3_BUCKET_NAME, 'Key': decrypted_object_key},
            ExpiresIn=3600
        )
        return url

    except Exception as e:
        print(f"Error generating presigned URL: {e}")
        return None
        
def decrypt_file(event, context):
    print(f"Received event: {event}")
    try:
        body = json.loads(event["body"])
        filename = body["filename"]
        group_id = body["groupId"]  

        encrypted_file_key = f"{group_id}/{filename}.enc"
        metadata = s3.head_object(Bucket=S3_BUCKET_NAME, Key=encrypted_file_key)['Metadata']
        file_group_id = metadata.get("encryption_group")  

        if file_group_id != group_id:
            return build_response(403, {"error": "Unauthorized: Group ID mismatch"})

        user_attributes = event.get("requestContext", {}).get("authorizer", {})
        username = user_attributes.get("username")
        if not username:
            return build_response(401, {"error": "Unauthorized: Username not found in token"})

        user_groups = get_user_groups_from_dynamodb(username)
        if group_id not in user_groups:
            return build_response(403, {"error": "Unauthorized: User not a member of this group"})

        s3_object = s3.get_object(Bucket=S3_BUCKET_NAME, Key=encrypted_file_key)
        encrypted_data_b64 = s3_object['Body'].read()
        encrypted_data = base64.b64decode(encrypted_data_b64)

        encrypted_key = metadata['encrypted_key']

        encryption_context = {"groupId": group_id}  

        decoded_encrypted_key = base64.b64decode(encrypted_key)

        decrypted_key_response = kms.decrypt(
            CiphertextBlob=decoded_encrypted_key,
            EncryptionContext=encryption_context
        )
        plaintext_key = decrypted_key_response["Plaintext"]

        nonce, tag, ciphertext = encrypted_data[:16], encrypted_data[16:32], encrypted_data[32:]
        cipher = AES.new(plaintext_key[:32], AES.MODE_EAX, nonce=nonce)
        decrypted_data = cipher.decrypt_and_verify(ciphertext, tag)

        decrypted_file_key = f"decrypted_files/{filename}"
        s3.put_object(Bucket=S3_BUCKET_NAME, Key=decrypted_file_key, Body=decrypted_data,
                      ContentType=metadata.get("ContentType", "application/octet-stream"))

        return build_response(200, {
            "message": f"File '{filename}' successfully decrypted and uploaded to 's3://{S3_BUCKET_NAME}/{decrypted_file_key}'"})

    except Exception as e:
        print(f"Error during decryption or upload: {e}")
        return build_response(403, {"error": "Unauthorized: Could not process decryption and upload request.",
                                    "details": str(e)})

def get_user_groups_from_dynamodb(username):
    try:
        response = groups_table.scan(
            FilterExpression=Attr('members').contains(username)
        )
        groups = response.get('Items', [])
        return [group['groupID'] for group in groups]
    except Exception as e:
        print(f"Error getting user groups from DynamoDB: {e}")
        return []

def list_encrypted_files(event, context):
    print(f"Received event: {event}")
    try:
        user_attributes = event.get('requestContext', {}).get('authorizer')
        print(f"User Attributes: {user_attributes}")  
        if not user_attributes:
            return build_response(401, {"error": "Unauthorized: Invalid or missing token"})

        username = user_attributes.get("username")
        if not username:
            return build_response(401, {"error": "Unauthorized: Username not found in token"})

        try:
            body = json.loads(event["body"])
            requested_group_id = body.get("groupId")
            if not requested_group_id:
                return build_response(400, {"error": "Missing groupId in request body"})
        except (json.JSONDecodeError, TypeError):
            return build_response(400, {"error": "Invalid JSON or missing request body"})

        user_groups = get_user_groups_from_dynamodb(username)
        if requested_group_id not in user_groups:
            return build_response(403, {"error": "Unauthorized: User not authorized for this group"})
        
        files = []
        
        response = s3.list_objects_v2(Bucket=S3_BUCKET_NAME, Prefix=requested_group_id + "/")
        if 'Contents' in response:
            for obj in response['Contents']:
                key = obj['Key']
                if key.endswith(".enc"):
                    filename = os.path.basename(key)[:-4]
                    try:
                        decrypt_event = {
                            "body": json.dumps({"filename": filename, "groupId": requested_group_id}),
                            "requestContext": {"authorizer": user_attributes}
                        }
                        decrypt_response = decrypt_file(decrypt_event, context)

                        if decrypt_response["statusCode"] != 200:
                            print(f"Decryption failed for {filename}: {decrypt_response['body']}")
                            files.append({"filename": filename, "downloadUrl": None})
                            continue

                        url = generate_presigned_url_helper(filename, requested_group_id, user_attributes)

                        if url is None:
                            print(f"Presigned URL generation failed for {filename}")
                            files.append({"filename": filename, "downloadUrl": None})
                            continue

                        files.append({"filename": filename, "downloadUrl": url})

                    except Exception as e:
                        print(f"Error processing file: {e}")
                        files.append({"filename": filename, "downloadUrl": None})
        return build_response(200, {"files": files})

    except Exception as e:
        print(f"Error listing files: {e}")
        return build_response(500, {"error": "Internal Server Error", "details": str(e)})

# --- Main Lambda Handler ---

def lambda_handler(event, context):
    """
    Main entry point for the file sharing Lambda function. Routes requests.
    """
    upload_path = "/upload"
    decrypt_path = "/decrypt"
    list_path = "/list"

    http_method = event.get("httpMethod")
    path = event.get("path")
    print(f"Received event: {event}")

    if http_method == "PUT" and path.startswith(upload_path) and event.get("pathParameters", {}).get("filename"):
        return upload_file(event, context)
    elif http_method == "POST" and path == decrypt_path:
        return decrypt_file(event, context)
    elif http_method == "POST" and path == list_path:
        return list_encrypted_files(event, context)
    else:
        return build_response(404, "404 Not Found")
