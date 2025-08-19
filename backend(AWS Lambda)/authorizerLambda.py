import boto3
import json
import os
import jwt

dynamodb = boto3.resource('dynamodb')
user_table = dynamodb.Table(os.environ.get('DYNAMODB_TABLE', 'board-users'))  # Replace if needed
JWT_SECRET = os.environ.get("JWT_SECRET", "your-super-secret-key")  # SET THIS!

def lambda_handler(event, context):
    print(f"Authorizer event: {event}")
    
    allowed_media_types = ["image/jpeg", "image/png", "application/pdf", "text/plain"]
    
    headers = event.get("headers", {})
    content_type = headers.get("Content-Type") or headers.get("content-type")
    
    token = event.get('authorizationToken')
    
    if not token:
        if content_type and content_type.lower() in allowed_media_types:
            print(f"Allowed binary media type detected: {content_type}. Granting access without token.")
            return generate_allow_policy("binary_upload", event.get("methodArn", "unknown"), {"content_type": content_type})
        else:
            print("No authorizationToken and no allowed media type found.")
            return generate_deny_policy("missing_token", event.get("methodArn", "unknown"))
    
    if token.startswith('Bearer '):
        token = token[7:]
    print(f"Extracted Token: {token}")
    
    try:
        decoded_token = jwt.decode(token, options={"verify_signature": False})
        print(f"Decoded Token (Unverified): {decoded_token}")
        username = decoded_token.get('username')
    
        if not username:
            print("No username found in token.")
            return generate_deny_policy(token, event.get('methodArn', 'unknown'))
    
        print(f"Looking up user: {username}")
        response = user_table.get_item(Key={'username': username})
        user_data = response.get('Item')
        print(f"DynamoDB Response: {response}")
        print(f"User Data: {user_data}")
    
        if not user_data:
            print(f"User not found in DynamoDB: {username}")
            return generate_deny_policy(token, event.get('methodArn', 'unknown'))
    
        verified_payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        print(f"Verified Payload: {verified_payload}")
    
        attributes = {
            'username': user_data['username'],
            'email': user_data.get('email'),
            'name': user_data.get('name'),
            'department': user_data.get('department'),
            'role': user_data.get('role')
        }
        print(f"Extracted Attributes: {attributes}")
    
        return generate_allow_policy(token, event['methodArn'], attributes)
    
    except jwt.ExpiredSignatureError:
        print("Token has expired.")
        return generate_deny_policy(token, event.get('methodArn', 'unknown'))
    except jwt.InvalidSignatureError:
        print("Invalid token signature.")
        return generate_deny_policy(token, event.get('methodArn', 'unknown'))
    except jwt.InvalidTokenError as e:
        print(f"Invalid token error: {e}")
        return generate_deny_policy(token, event.get('methodArn', 'unknown'))
    except Exception as e:
        print(f"Unexpected error in authorizer: {e}")
        return generate_deny_policy('error', event.get('methodArn', 'unknown'))

def generate_allow_policy(principal_id, method_arn, context_data):
    try:
        parts = method_arn.split(':')
        api_gateway_arn_parts = parts[5].split('/')
        api_id = api_gateway_arn_parts[0]
        stage = api_gateway_arn_parts[1]
        resource_arn = f"arn:aws:execute-api:{parts[3]}:{parts[4]}:{api_id}/{stage}/*/*"
        print(f"generate_allow_policy - Resource ARN: {resource_arn}")
    except Exception as e:
        print(f"Error parsing methodArn: {e}")
        return generate_deny_policy(principal_id, method_arn)
    
    return {
        'principalId': principal_id,
        'policyDocument': {
            'Version': '2012-10-17',
            'Statement': [
                {
                    'Action': 'execute-api:Invoke',
                    'Effect': 'Allow',
                    'Resource': resource_arn
                }
            ]
        },
        'context': context_data
    }

def generate_deny_policy(principal_id, method_arn):
    print(f"generate_deny_policy - Principal ID: {principal_id}, Resource: {method_arn}")
    try:
        parts = method_arn.split(':')
        api_gateway_arn_parts = parts[5].split('/')
        api_id = api_gateway_arn_parts[0]
        stage = api_gateway_arn_parts[1]
        resource_arn = f"arn:aws:execute-api:{parts[3]}:{parts[4]}:{api_id}/{stage}/*/*"
        print(f"generate_deny_policy - Resource ARN: {resource_arn}")
    except Exception as e:
        print(f"Error parsing methodArn: {e}")
        resource_arn = "*"
    return {
        'principalId': principal_id,
        'policyDocument': {
            'Version': '2012-10-17',
            'Statement': [
                {
                    'Action': 'execute-api:Invoke',
                    'Effect': 'Deny',
                    'Resource': resource_arn
                }
            ]
        }
    }
