import json
import boto3
import os
import jwt
import datetime
import uuid
from decimal import Decimal
from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import ClientError

# --- Configuration (Environment Variables) ---
# Ensure these environment variables are set in your Lambda configuration
JWT_SECRET = os.environ.get("JWT_SECRET", "YOUR_DEFAULT_SECRET") # Use a strong secret in production
REGION_NAME = os.environ.get("AWS_REGION", "us-east-1")
DYNAMODB_TABLE_NAME = os.environ.get("DYNAMODB_TABLE_NAME", "ChatMessages") # Replace with your messages table name
GROUPS_TABLE_NAME = os.environ.get("GROUPS_TABLE_NAME", "ChatGroups")   # Replace with your groups table name

# --- AWS Clients ---
dynamodb = boto3.resource("dynamodb", region_name=REGION_NAME)
table = dynamodb.Table(DYNAMODB_TABLE_NAME)
groups_table = dynamodb.Table(GROUPS_TABLE_NAME)

# --- Helper Functions ---

def build_response(status_code, body):
    """Builds a standard API Gateway response object."""
    return {
        "statusCode": status_code,
        "headers": {
            "Access-Control-Allow-Origin": "*", # Adjust for security in production
            "Access-Control-Allow-Headers": "Content-Type,Authorization", # Allow Authorization header
            "Access-Control-Allow-Methods": "OPTIONS,POST,GET", # Specify allowed methods
            "Content-Type": "application/json"
        },
        "body": json.dumps(body, cls=DecimalEncoder) # Use DecimalEncoder for DynamoDB Decimals
    }

class DecimalEncoder(json.JSONEncoder):
    """Helper class to convert DynamoDB Decimal objects to JSON numbers."""
    def default(self, obj):
        if isinstance(obj, Decimal):
            # Check if it's an integer
            if obj % 1 == 0:
                return int(obj)
            else:
                return float(obj)
        # Let the base class default method raise the TypeError
        return super(DecimalEncoder, self).default(obj)

def verify_jwt(token):
    """Verifies the JWT token and returns the payload or None."""
    if not JWT_SECRET or JWT_SECRET == "YOUR_DEFAULT_SECRET":
        print("ERROR: JWT_SECRET environment variable is not set or is using the default value.")
        print("WARNING: Proceeding without proper JWT validation due to missing/default secret.")
        # Fallback for testing without a real JWT (REMOVE IN PRODUCTION)
        try:
            if token.startswith("test_token_for_"):
                 parts = token.split("_")
                 if len(parts) == 4:
                     return {"username": parts[3]}
            print("ERROR: Cannot decode token without secret and no valid fallback.")
            return None
        except Exception as e:
            print(f"An unexpected error occurred during JWT fallback: {e}")
            return None
    else:
        # Normal verification when JWT_SECRET is properly set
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
            print(f"An unexpected error occurred during JWT verification: {e}")
            return None


def get_user_attributes(event):
    """Extracts user attributes from the JWT token in the Authorization header."""
    try:
        # Case-insensitive check for Authorization header
        auth_header = None
        if 'headers' in event and event['headers']:
            auth_header = event['headers'].get('Authorization') or event['headers'].get('authorization')

        if not auth_header:
            print("Authorization header missing.")
            return None

        if auth_header.startswith('Bearer '):
            token = auth_header[7:]
        else:
            token = auth_header

        user_data = verify_jwt(token)
        return user_data

    except Exception as e:
        print(f"Error extracting user attributes: {e}")
        return None

def get_user_groups_from_dynamodb(username):
    """Fetches the list of group IDs a user is a member of (using List check)."""
    groups = []
    try:
        # Scan operation can be inefficient for large tables.
        # Consider a secondary index if performance becomes an issue.
        # FilterExpression changed to check if the list 'members' contains the username.
        response = groups_table.scan(
            FilterExpression='contains(members, :username)',
            ExpressionAttributeValues={':username': username}
        )
        items = response.get('Items', [])
        # Handle pagination if the table is large
        while 'LastEvaluatedKey' in response:
             response = groups_table.scan(
                 FilterExpression='contains(members, :username)',
                 ExpressionAttributeValues={':username': username},
                 ExclusiveStartKey=response['LastEvaluatedKey']
             )
             items.extend(response.get('Items', []))

        groups = [group['groupID'] for group in items] # Ensure correct key 'groupID'
        return groups
    except ClientError as e:
        # Handle potential error if 'members' attribute is not a list or string
        if e.response['Error']['Code'] == 'ValidationException':
             print(f"ValidationException likely due to incorrect data type for 'members' attribute during scan for user {username}. Expected List or String.")
        else:
            print(f"Error getting user groups from DynamoDB: {e.response['Error']['Message']}")
        return []
    except Exception as e:
        print(f"Unexpected error getting user groups: {e}")
        return []

# --- Internal Logic Functions (Not directly routed) ---

def _perform_remove_user(removing_username, group_id, username_to_remove):
    """Internal logic to remove a user from a group's members list."""
    try:
        # Get group details
        group_response = groups_table.get_item(Key={'groupID': group_id})
        group = group_response.get('Item')

        if not group:
            return build_response(404, {'error':'Group not found'})

        # Check if the remover is an admin (assuming admins is also a List)
        admins = group.get('admins', []) # Default to empty list
        if removing_username not in admins:
             return build_response(403, {"error": "Forbidden: Only admins can remove users"})

        # Check if the user to remove is actually a member
        members = group.get('members', []) # Default to empty list
        if username_to_remove not in members:
            return build_response(404, {'error': f'User "{username_to_remove}" not found in this group'})

        # Check if the user to remove is also an admin - prevent removing other admins
        if username_to_remove in admins:
            return build_response(403, {"error": "Forbidden: Cannot remove another admin. Demote first if necessary."})

        # --- Remove user from the list ---
        # 1. Create the updated list in Python
        updated_members = [member for member in members if member != username_to_remove]

        # 2. Update the item in DynamoDB with the new list
        groups_table.update_item(
            Key={'groupID': group_id},
            UpdateExpression="SET members = :new_list",
            ExpressionAttributeValues={
                ':new_list': updated_members
            },
            # Optional: Add a condition to ensure the item hasn't changed since get_item
            # ConditionExpression="attribute_exists(groupID)" # Or more specific check
            ReturnValues="UPDATED_NEW"
        )

        return build_response(200, {'message': f'User "{username_to_remove}" removed from group "{group.get("groupName", group_id)}" successfully'})

    except ClientError as e:
        print(f"DynamoDB error removing user (list method): {e.response['Error']['Message']}")
        return build_response(500, {'error': 'Internal Server Error: Failed to remove user'})
    except Exception as e:
        print(f"Error removing user (list method): {e}")
        return build_response(500, {'error': 'Internal Server Error', 'details': str(e)})


def _perform_delete_group(deleting_username, group_id):
    """Internal logic to delete a group."""
    try:
        # Get group details to verify admin status
        group_response = groups_table.get_item(Key={'groupID': group_id})
        group = group_response.get('Item')

        if not group:
            return build_response(404, {'error':'Group not found'})

        # Check if the deleter is an admin (assuming admins is a List)
        admins = group.get('admins', []) # Default to empty list
        if deleting_username not in admins:
             return build_response(403, {"error": "Forbidden: Only admins can delete this group"})

        # Delete the group item
        groups_table.delete_item(Key={'groupID': group_id})

        # Optional: Add message deletion logic here if needed (e.g., async cleanup)
        print(f"Group {group_id} deleted by {deleting_username}. Associated messages NOT automatically deleted.")

        return build_response(200, {'message': f'Group "{group.get("groupName", group_id)}" deleted successfully'})

    except ClientError as e:
        print(f"DynamoDB error deleting group: {e.response['Error']['Message']}")
        return build_response(500, {'error': 'Internal Server Error: Failed to delete group'})
    except Exception as e:
        print(f"Error deleting group: {e}")
        return build_response(500, {'error': 'Internal Server Error', 'details': str(e)})


# --- Route Handlers (Mapped in lambda_handler) ---

def get_messages(event, context):
    """Fetches messages for a specific group if the user is a member (using List check)."""
    user_data = get_user_attributes(event)
    if not user_data or 'username' not in user_data:
        return build_response(401, {"error": "Unauthorized: Invalid or missing token/username"})

    username = user_data['username']

    try:
        body = json.loads(event.get("body", "{}"))
        group_id = body.get("groupId")

        if not group_id:
             return build_response(400, {"error": "Bad Request: Missing groupId in request body"})

        # Verify user is part of the group before fetching messages
        # Check directly using get_item as scan might be slow/eventually consistent
        group_response = groups_table.get_item(Key={'groupID': group_id})
        group = group_response.get('Item')

        if not group or username not in group.get('members', []): # Check against list
             # Optionally double-check with scan if needed, but get_item is usually preferred here
             # user_groups = get_user_groups_from_dynamodb(username)
             # if group_id not in user_groups:
             return build_response(403, {"error": "Forbidden: User not a member of this group"})

        # Fetch messages for the group using Scan (as per original code)
        response = table.scan(
            FilterExpression='groupId = :group_id',
            ExpressionAttributeValues={':group_id': group_id}
        )
        # TODO: Add pagination for scan if message table can be large

        messages = response.get('Items', [])

        # Sort messages by timestamp (as per original code)
        messages.sort(key=lambda x: x.get('timestamp', 0))

        return build_response(200, {"messages": messages}) # DecimalEncoder handles Decimals

    except json.JSONDecodeError:
         return build_response(400, {"error": "Bad Request: Invalid JSON format in request body"})
    except ClientError as e:
        print(f"DynamoDB error getting messages: {e.response['Error']['Message']}")
        return build_response(500, {"error": f"Internal Server Error: Failed to retrieve messages"})
    except Exception as e:
        print(f"Error getting messages: {e}")
        return build_response(500, {"error": f"Internal Server Error: {str(e)}"})

def send_message(event, context):
    """Sends a message to a specific group if the user is a member (using List check)."""
    user_data = get_user_attributes(event)
    if not user_data or 'username' not in user_data:
        return build_response(401, {"error": "Unauthorized: Invalid or missing token/username"})

    username = user_data['username']

    try:
        body = json.loads(event.get('body', '{}'))
        message_text = body.get('messageText')
        group_id = body.get('groupId')

        if not message_text or not group_id:
            return build_response(400, {"error": "Bad Request: Missing messageText or groupId"})

        # Verify user is part of the group before sending
        group_response = groups_table.get_item(Key={'groupID': group_id})
        group = group_response.get('Item')

        if not group or username not in group.get('members', []): # Check against list
             return build_response(403, {"error": "Forbidden: User not authorized to send messages to this group"})

        message_id = str(uuid.uuid4())
        timestamp = int(datetime.datetime.now(datetime.timezone.utc).timestamp()) # Use UTC timestamp

        item = {
            'messageId': message_id,       # Primary key for messages table
            'senderUsername': username,
            'groupId': group_id,
            'messageText': message_text,
            'timestamp': timestamp,
        }

        table.put_item(Item=item)

        return build_response(200, {"message": "Message sent successfully", "messageId": message_id})

    except json.JSONDecodeError:
         return build_response(400, {"error": "Bad Request: Invalid JSON format"})
    except ClientError as e:
        print(f"DynamoDB error sending message: {e.response['Error']['Message']}")
        return build_response(500, {"error": "Internal Server Error: Failed to send message"})
    except Exception as e:
        print(f"Error sending message: {e}")
        return build_response(500, {"error": f"Internal Server Error: {str(e)}"})

def handle_group_creation_or_deletion(event, context):
    """Handles creating OR deleting a group based on 'action' param. Route: /groups/create"""
    user_data = get_user_attributes(event)
    if not user_data or 'username' not in user_data:
        return build_response(401, {"error": "Unauthorized: Invalid or missing token/username"})

    requesting_username = user_data['username']

    try:
        body = json.loads(event.get('body', '{}'))
        action = body.get('action', 'create') # Default action is create

        if action == 'delete':
            # --- Delete Group Logic ---
            group_id = body.get('groupId')
            if not group_id:
                 return build_response(400, {"error": "Bad Request: Missing groupId for delete action"})
            # Call internal delete function (which now checks list admins)
            return _perform_delete_group(requesting_username, group_id)

        elif action == 'create':
            # --- Create Group Logic ---
            group_name = body.get('groupName')
            if not group_name:
                return build_response(400, {"error": "Bad Request: Missing groupName for create action"})

            group_id = str(uuid.uuid4())
            # Create with Lists instead of Sets
            new_group = {
                'groupID': group_id,
                'groupName': group_name,
                'members': [requesting_username], # Store as List
                'admins': [requesting_username]   # Store as List
            }
            groups_table.put_item(
                Item=new_group,
                ConditionExpression='attribute_not_exists(groupID)'
            )
            return build_response(201, {'message': 'Group created successfully', 'groupId': group_id, 'groupName': group_name})

        else:
            return build_response(400, {"error": f"Bad Request: Invalid action '{action}' specified"})

    except json.JSONDecodeError:
         return build_response(400, {"error": "Bad Request: Invalid JSON format"})
    except ClientError as e:
        if e.response['Error']['Code'] == 'ConditionalCheckFailedException':
             # This applies only to create action
             print(f"Attempted to create group with duplicate ID (rare): {group_id}")
             return build_response(500, {'error': 'Internal server error: Failed to generate unique group ID.'})
        print(f"DynamoDB error in group create/delete: {e.response['Error']['Message']}")
        return build_response(500, {'error': f'Internal Server Error: Failed to {action} group'})
    except Exception as e:
        print(f"Error in group create/delete: {e}")
        return build_response(500, {'error': 'Internal Server Error', 'details': str(e)})


def handle_group_invite_or_remove(event, context):
    """Handles inviting OR removing a user based on 'action' param using List operations. Route: /groups/invite"""
    user_data = get_user_attributes(event)
    if not user_data or 'username' not in user_data:
        return build_response(401, {"error": "Unauthorized: Invalid or missing token/username"})

    requesting_username = user_data['username'] # This is the inviter or remover

    try:
        body = json.loads(event.get('body', '{}'))
        action = body.get('action', 'invite') # Default action is invite
        group_id = body.get('groupId')

        if not group_id:
             return build_response(400, {"error": "Bad Request: Missing groupId"})

        if action == 'remove':
            # --- Remove User Logic ---
            username_to_remove = body.get('usernameToRemove')
            if not username_to_remove:
                 return build_response(400, {"error": "Bad Request: Missing usernameToRemove for remove action"})
            if requesting_username == username_to_remove:
                 return build_response(400, {"error": "Bad Request: Cannot remove yourself via this action."})
            # Call internal remove function (which now uses list removal)
            return _perform_remove_user(requesting_username, group_id, username_to_remove)

        elif action == 'invite':
            # --- Invite User Logic (using list_append) ---
            username_to_invite = body.get('usernameToInvite')
            if not username_to_invite:
                return build_response(400, {"error": "Bad Request: Missing usernameToInvite for invite action"})
            if requesting_username == username_to_invite:
                 return build_response(400, {"error": "Bad Request: Cannot invite yourself"})

            # Get group details first to check admin status (still needed)
            group_response = groups_table.get_item(Key={'groupID': group_id})
            group = group_response.get('Item')
            if not group:
                return build_response(404, {'error':'Group not found'})

            # Check if the inviter is an admin (using List check)
            admins = group.get('admins', []) # Default to empty list
            if requesting_username not in admins:
                 return build_response(403, {"error": "Forbidden: Only admins can invite users"})

            # Add user to the members list using list_append, only if they aren't already there
            # list_append requires the item to add to be a list itself
            groups_table.update_item(
                Key={'groupID': group_id},
                UpdateExpression="SET members = list_append(if_not_exists(members, :empty_list), :user_to_add)",
                ConditionExpression="attribute_not_exists(members) OR not contains(members, :username_str)", # Prevent adding duplicates
                ExpressionAttributeValues={
                    ':user_to_add': [username_to_invite], # User must be in a list for list_append
                    ':empty_list': [],                  # Provide an empty list if 'members' doesn't exist
                    ':username_str': username_to_invite # Username as a string for the 'contains' check
                 },
                ReturnValues="UPDATED_NEW"
            )
            return build_response(200, {'message': f'User "{username_to_invite}" invited to group "{group.get("groupName", group_id)}" successfully'})

        else:
            return build_response(400, {"error": f"Bad Request: Invalid action '{action}' specified"})

    except json.JSONDecodeError:
         return build_response(400, {"error": "Bad Request: Invalid JSON format"})
    except ClientError as e:
        if e.response['Error']['Code'] == 'ConditionalCheckFailedException':
             # This likely means the user was already in the group during an invite attempt
             print(f"ConditionalCheckFailedException on invite/remove for group {group_id}. User likely already exists (invite) or condition failed.")
             # Check if it was an invite action to provide a better message
             body = json.loads(event.get('body', '{}'))
             action = body.get('action', 'invite')
             if action == 'invite':
                 username_invited = body.get('usernameToInvite')
                 return build_response(409, {'error': f'Conflict: User "{username_invited}" is already a member of this group.'})
             else: # Should be less common for remove, but handle generically
                 return build_response(409, {'error': 'Conflict: The operation could not be completed due to conflicting state.'})
        else:
            print(f"DynamoDB error in group invite/remove (list method): {e.response['Error']['Message']}")
            return build_response(500, {'error': f'Internal Server Error: Failed to {action} user'})
    except Exception as e:
        print(f"Error in group invite/remove (list method): {e}")
        return build_response(500, {'error': 'Internal Server Error', 'details': str(e)})


def get_user_groups(event, context):
    """Fetches all groups a specific user is a member of (using List check). Route: /groups/user"""
    user_data = get_user_attributes(event)
    # if not user_data or 'username' not in user_data:
    #     return build_response(401, {"error": "Unauthorized: Authentication required to fetch user groups"})

    try:
        body = json.loads(event.get('body', '{}'))
        username = body.get('username')

        if not username:
             return build_response(400, {"error": "Bad Request: Missing username in request body"})

        # Use the helper function which now uses 'contains' for lists
        group_ids = get_user_groups_from_dynamodb(username)

        # Fetch full group details using BatchGetItem
        groups_details = []
        if group_ids:
            keys_to_get = [{'groupID': gid} for gid in group_ids]
            try:
                # Handle potential pagination in batch_get_item if many groups
                unprocessed_keys = keys_to_get
                while unprocessed_keys:
                     response = dynamodb.batch_get_item(
                         RequestItems={ GROUPS_TABLE_NAME: {'Keys': unprocessed_keys} }
                     )
                     retrieved_items = response.get('Responses', {}).get(GROUPS_TABLE_NAME, [])
                     groups_details.extend(retrieved_items)
                     unprocessed_keys = response.get('UnprocessedKeys', {}).get(GROUPS_TABLE_NAME, {}).get('Keys')
                     if unprocessed_keys:
                          print(f"Retrying {len(unprocessed_keys)} unprocessed keys...") # Add delay/backoff if needed

            except ClientError as e:
                 print(f"DynamoDB error fetching group details: {e.response['Error']['Message']}")
                 return build_response(500, {'error': 'Internal Server Error: Failed to retrieve full group details'})

        # Return the full group details
        return build_response(200, {'groups': groups_details}) # Use DecimalEncoder

    except json.JSONDecodeError:
         return build_response(400, {"error": "Bad Request: Invalid JSON format"})
    except Exception as e:
        print(f"Error getting user groups: {e}")
        return build_response(500, {'error': 'Internal Server Error', 'details': str(e)})


# --- Main Lambda Handler ---

def lambda_handler(event, context):
    """
    Main entry point for the Lambda function. Routes requests based on
    HTTP method and path, using the original path structure.
    Now compatible with Lists for members/admins.
    """
    # Original API paths from the first code snippet
    get_messages_path = "/messages/role"
    send_message_path = "/messages/send" # Added path for sending messages
    create_or_delete_group_path = "/groups/create" # Overloaded path
    invite_or_remove_user_path = "/groups/invite" # Overloaded path
    get_user_groups_path = "/groups/user"

    http_method = event.get("httpMethod", "POST").upper()
    path = event.get("path", "")
    print(f"Received {http_method} request for path: {path}")
    # print(f"Full event: {json.dumps(event, cls=DecimalEncoder, indent=2)}") # Verbose logging

    # Router using original paths + added send path + overloaded paths
    if http_method == "POST" and path == get_messages_path:
        print(f"Routing to get_messages ({path})")
        return get_messages(event, context)
    elif http_method == "POST" and path == send_message_path:
        print(f"Routing to send_message ({path})")
        return send_message(event, context)
    elif http_method == "POST" and path == create_or_delete_group_path:
        print(f"Routing to handle_group_creation_or_deletion ({path})")
        return handle_group_creation_or_deletion(event, context)
    elif http_method == "POST" and path == invite_or_remove_user_path:
        print(f"Routing to handle_group_invite_or_remove ({path})")
        return handle_group_invite_or_remove(event, context)
    elif http_method == "POST" and path == get_user_groups_path:
        print(f"Routing to get_user_groups ({path})")
        return get_user_groups(event, context)
    # Handle OPTIONS request for CORS preflight
    elif http_method == "OPTIONS":
        print(f"Handling OPTIONS request for CORS preflight on path: {path}")
        # Return CORS headers for preflight checks on any path
        return build_response(200, {"message": "CORS preflight successful"})
    else:
        print(f"Path or method not matched: {http_method} {path}")
        # Return 404 for undefined paths/methods
        return build_response(404, {"error": f"Not Found: The requested resource ({path}) or method ({http_method}) was not found."})
