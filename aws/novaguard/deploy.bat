@echo off
REM ============================================================
REM  NovaGuard - Deployment Script for AWS
REM  Deploys the SAM stack to your AWS account
REM ============================================================

echo.
echo  ======================================
echo   NovaGuard - AWS Deployment
echo  ======================================
echo.

REM Check prerequisites
where aws >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] AWS CLI not found. Install from https://aws.amazon.com/cli/
    exit /b 1
)

where sam >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] AWS SAM CLI not found. Install from https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html
    exit /b 1
)

REM Configuration
set STACK_NAME=novaguard-stack
set REGION=us-east-1
set ENVIRONMENT=dev

echo [1/4] Building SAM application...
sam build -t infrastructure\template.yaml

echo.
echo [2/4] Deploying to AWS...
sam deploy ^
    --stack-name %STACK_NAME% ^
    --region %REGION% ^
    --capabilities CAPABILITY_IAM ^
    --parameter-overrides Environment=%ENVIRONMENT% ^
    --resolve-s3 ^
    --no-confirm-changeset ^
    --no-fail-on-empty-changeset

echo.
echo [3/4] Uploading policy document to S3...
REM Get the bucket name from stack outputs
for /f "tokens=*" %%i in ('aws cloudformation describe-stacks --stack-name %STACK_NAME% --region %REGION% --query "Stacks[0].Outputs[?OutputKey==''PolicyBucketName''].OutputValue" --output text') do set BUCKET_NAME=%%i

echo Bucket: %BUCKET_NAME%
aws s3 cp policies\company_policy.txt s3://%BUCKET_NAME%/policies/company_policy.txt

echo.
echo [4/4] Getting API endpoint...
for /f "tokens=*" %%i in ('aws cloudformation describe-stacks --stack-name %STACK_NAME% --region %REGION% --query "Stacks[0].Outputs[?OutputKey==''ApiEndpoint''].OutputValue" --output text') do set API_URL=%%i

echo.
echo  ======================================
echo   Deployment Complete!
echo  ======================================
echo.
echo  API Endpoint: %API_URL%
echo  S3 Bucket:    %BUCKET_NAME%
echo.
echo  NEXT STEPS:
echo  1. Create a Bedrock Knowledge Base in the AWS Console
echo     - Point it to s3://%BUCKET_NAME%/policies/
echo     - Use S3 Vector Engine (Quick Storage)
echo     - Copy the Knowledge Base ID
echo  2. Create a Verified Permissions Policy Store (optional)
echo  3. Update the stack with the IDs:
echo     sam deploy --parameter-overrides KnowledgeBaseIdParam=YOUR_KB_ID PolicyStoreIdParam=YOUR_PS_ID
echo  4. Update frontend/script.js API_BASE to: %API_URL%
echo.
