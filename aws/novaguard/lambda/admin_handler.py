"""
NovaGuard - Admin Handler Lambda Function
==========================================
Handles administrative operations:
- Policy document upload to S3
- System status checks
- Knowledge base sync status
"""

import json
import os
import base64
import logging
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

POLICY_BUCKET = os.environ.get('POLICY_BUCKET', '')
KNOWLEDGE_BASE_ID = os.environ.get('KNOWLEDGE_BASE_ID', 'PLACEHOLDER')
ENVIRONMENT = os.environ.get('ENVIRONMENT', 'dev')

s3_client = boto3.client('s3')


def build_response(status_code: int, body: dict) -> dict:
    """Build standardized API Gateway response."""
    return {
        'statusCode': status_code,
        'headers': {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Headers': 'Content-Type,X-Amz-Date,Authorization,X-Api-Key,X-User-Role',
            'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
        },
        'body': json.dumps(body)
    }


def handle_upload(event):
    """Handle policy document upload to S3."""
    try:
        body = json.loads(event.get('body', '{}'))
        filename = body.get('filename', 'policy.txt')
        content = body.get('content', '')
        content_type = body.get('content_type', 'text/plain')

        if not content:
            return build_response(400, {'error': 'No content provided'})

        # If content is base64 encoded (for binary files)
        if body.get('is_base64', False):
            file_content = base64.b64decode(content)
        else:
            file_content = content.encode('utf-8')

        # Upload to S3
        s3_client.put_object(
            Bucket=POLICY_BUCKET,
            Key=f'policies/{filename}',
            Body=file_content,
            ContentType=content_type,
            Metadata={
                'uploaded-by': 'novaguard-admin',
                'environment': ENVIRONMENT
            }
        )

        logger.info(f"Uploaded policy: {filename} to {POLICY_BUCKET}")

        return build_response(200, {
            'message': f'Policy "{filename}" uploaded successfully',
            'bucket': POLICY_BUCKET,
            'key': f'policies/{filename}',
            'note': 'Remember to sync your Bedrock Knowledge Base after uploading new policies.'
        })

    except ClientError as e:
        logger.error(f"S3 upload failed: {e}")
        return build_response(500, {'error': f'Upload failed: {str(e)}'})


def handle_status():
    """Return system status and configuration."""
    status = {
        'service': 'NovaGuard Admin',
        'environment': ENVIRONMENT,
        'policy_bucket': POLICY_BUCKET,
        'knowledge_base_configured': KNOWLEDGE_BASE_ID != 'PLACEHOLDER',
        'knowledge_base_id': KNOWLEDGE_BASE_ID if KNOWLEDGE_BASE_ID != 'PLACEHOLDER' else None,
    }

    # Check S3 bucket contents
    try:
        response = s3_client.list_objects_v2(
            Bucket=POLICY_BUCKET,
            Prefix='policies/',
            MaxKeys=50
        )
        policies = []
        for obj in response.get('Contents', []):
            policies.append({
                'key': obj['Key'],
                'size_bytes': obj['Size'],
                'last_modified': obj['LastModified'].isoformat()
            })
        status['uploaded_policies'] = policies
        status['policy_count'] = len(policies)
    except ClientError as e:
        status['uploaded_policies'] = []
        status['s3_error'] = str(e)

    return build_response(200, status)


def lambda_handler(event, context):
    """Main entry point for admin operations."""
    http_method = event.get('httpMethod', 'GET')
    path = event.get('path', '')

    if http_method == 'OPTIONS':
        return build_response(200, {'message': 'OK'})

    if http_method == 'GET' or path.endswith('/status'):
        return handle_status()

    if http_method == 'POST' and path.endswith('/upload'):
        return handle_upload(event)

    return build_response(404, {'error': 'Not found'})
