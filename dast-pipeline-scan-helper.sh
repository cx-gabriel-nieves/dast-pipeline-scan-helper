#!/bin/bash

# CxOne DAST Environment and Scan Initation Script
#   Version: 1.3
#   Repo URL: https://github.com/cx-gabriel-nieves/dast-pipeline-scan-helper (May not be publicly accessible)
# 
#  The following script will create an environment if it doesn't exist, then initiate a scan.
#  If the environment already exists, it will simply initiate a scan.
# 
# - This is intended for running scans on environments that are either don't need authentication or already exist with authentication set up
# - If authentication for the DAST environment is needed, the environment should be created in the CxOne UI
# - This script should be run under an OS with bash (i.e. ubuntu, fedora)
# - This script is set up to be used with oauth client authentication
# 
# The bulk of the configuration is handled via environment variables, documented below.

# Required auth-related environment variables:
#  [Oauth Client-based Authentication]
#    CX_CLIENT_ID     - CxOne oauth client_id
#    CX_CLIENT_SECRET - CxOne oauth client_secret
#    CX_TENANT        - CxOne tenant name
#    CX_BASE_URI      - the link to cxone (i.e. https://ast.checkmarx.net, https://us.ast.checkmarx.net)
#    CX_BASE_AUTH_URI - the link to cxone (i.e. https://iam.checkmarx.net, https://us.iam.checkmarx.net)
# 
#  [API Key-based Authentication]
#    CX_APIKEY        - CxOne API key

# Required DAST environment-related environment variables:
#   CX_DAST_ENV_NAME   - the name of the environment to be created. If this is to be set to the repository name, then uncomment the line in the repository matching section of the customization section
#   CX_DAST_TARGET_URL - web application url, target URL to be scanned

# Optional environment variables:
#   CX_DAST_LOCAL_SCAN - set to 1 to use CLI-based scan even if public scanning is available. 
#                      - This should be set to 1 if running a private scan and not using a tunnel
# 
#   CX_DAST_TUNNEL     - tunnel name to use for dast scan. setting this will change the scan to use a private scan
#                      - when using a tunnel, it should have been created in CxOne UI in advance
#                      - if a scan was initially set up to be public and a tunnel is added afterwards, the scan will be initiated through CLI
# 
#   CX_DAST_FAIL_THRESHOLD - Lowest severity to fail execution (all, info, low, medium, high, critical).
#                          - when using local scan, this is processed through the DAST-CLI natively
# 
#   CX_DAST_OPENAPI_PATH - Specify a path to an openapi file to import into the environment 
#                        - Takes priority over CX_DAST_OPENAPI_URL
# 
#   CX_DAST_OPENAPI_URL - Specify a path to an openapi file's URL to import into the environment
# 
# 
# On top of the environment variables, there are some customization options below if you want to use the repo name for the environment name or if you want to use a JWT token.


# --------- START CUSTOMIZATION -------------------------------------

## [Customization] Repository Name Matching
## If using Azure and want the environment name to match the repository, then uncomment one of the lines based on the pipeline it's being run in

## ADO Repository:
# CX_DAST_ENV_NAME="$(Build.Repository.Name)"

## GitHub Repository (include owner):
# CX_DAST_ENV="$GITHUB_REPOSITORY"

## GitHub Repository (exclude owner):
# CX_DAST_ENV="$(grep -Po '[^/]+$' <<< "$GITHUB_REPOSITORY")"

## GitLab Repository:
# CX_DAST_ENV="$CI_PROJECT_NAME"



## [Customization] Pre-scan JWT Generation
# Enable the use of a function to be triggered before a scan starts to generate a token to be used in the Authorization header

# If you require use of a token to be generated before the scan, set use_jwt_token to 1 and update the logic in the generate_jwt_token function
declare -ir use_jwt_token=0

# The value of jwt_token will be set on an "Authorization" header
# Assign the resulting token to the "jwt_token" variable
# Here's an example of what the token should look typically like: Bearer a1e13d=
function generate_jwt_token() {
  # --- Start example token generation function

  # [Step 1]
  # Issue a request to a token API endpoint with the required credentials
  local jwt_req=$(curl \
    --silent \
    -w "\n%{http_code}" \
    --data '{"client_id":"test","client_secret":"test"}' \
    -H "Content-type: application/json" \
    https://dast.cx.gaben.link/auth/json/token
  )

  # This returns a response:
  # {
  #   "errorCode": 0,
  #   "errorMsg": "Success. To continue with token testing, grab {%json:token.token%} to in session management and query \/api\/whoami",
  #   "token": {
  #       "type": "Bearer",
  #       "token": "dGVzdA==",
  #       "expires": 0
  #   }
  # }
  # 200

  # Get the last line
  local -i status_code=$(tail -n1 <<< "$jwt_req")
  
  # Get all but the last line which contains the status code
  local jwt_res=$(sed '$ d' <<< "$jwt_req")
  

  # [Step 2]
  # if there's a response code you can check to see if the response is valid, then retrieve it
  local jwt_errorCode=$(jq -r .errorCode <<< "$jwt_res")


  # [Step 3]
  # If the response code is valid, then proceed
  if [ $jwt_errorCode -eq 0 -a $status_code -eq 200 ]; then
    echo "Successfully generated jwt"

    # [Step 4a]
    # Parse out the token information from the JSON response
    local generated_jwt_token_type=$(jq -r .token.type <<< "$jwt_res")
    local generated_jwt_token_value=$(jq -r .token.token <<< "$jwt_res")

    # [Step 5]
    # Assign the resulting token to jwt_token. The jwt_token variable will be pulled to use for the authorization header
    # Ensure that jwt_token is not a 'local' variable so it can be read from the rest of the script
    jwt_token="${generated_jwt_token_type} ${generated_jwt_token_value}"

  # [Step 4b]
  # If response code is invalid, error out the script
  else
    echo -e "Error: Failed to generate jwt token\n$jwt_res" >&2
    exit 81
  fi


  # --- End example token generation function
}

# --------- END CUSTOMIZATION ---------------------------------------

# For loading in environment variables from an external file
# Requires debug flag to prevent injection
[ "$CX_DEBUG" = 1 -a -f .cx_env ] && . .cx_env

# Global variable declrations, do not change
readonly CORRELATION_ID=$(uuidgen)
declare jwt_token=""
declare access_token=""
declare environment_id=""
declare environment_details=""
declare is_public=""
declare env_name_uri_encoded=""
declare env_domain_uri_encoded=""
declare auth_session_id=""
declare -i scan_status_interval=15
declare -i watch_cloud_scan=1
declare -i cloud_scan_success=0
declare cloud_scan_status=""
declare -i auth_failures=0
declare -i final_exit_code=0
declare -i use_apikey=0

function _variable_sanity_check() {
  local missing_conf_var=0
  local missing_auth_var=0
  local -a missing_auth_variables=()
  local bad_var=0
  
  # Check required auth vars
  if [ -n "$CX_APIKEY" ]; then
    use_apikey=1
    _cxone_parse_apikey || missing_auth_var=1
  else
    for var_name in CX_CLIENT_ID CX_CLIENT_SECRET CX_TENANT CX_BASE_URI CX_BASE_AUTH_URI; do
      [ -z "$(eval echo "\$$var_name")" ] && { echo "Error: Required variable \"$var_name\" is not set" >&2; missing_auth_var=1; }
    done
  fi

  [ $missing_auth_var -eq 1 ] && { echo "There are missing required authentication variables. Exiting." >&2; exit 81; }

  # Check required conf vars
  [ -z "$CX_DAST_ENV_NAME" ] && { echo "Error: Script does not have an environment name set. If using in an Azure pipeline, then uncomment the CX_DAST_ENV_NAME line" >&2; missing_conf_var=1; }
  [ -z "$CX_DAST_TARGET_URL" ] && { echo "Error: Required variable \"CX_DAST_TARGET_URL\" is not set" >&2; missing_conf_var=1; }
  
  # Check optional conf vars
  [ -z "$CX_DAST_LOCAL_SCAN" ] && { echo "Warning: Optional variable \"CX_DAST_LOCAL_SCAN\" is not set. Defaulting to 0." >&2; CX_DAST_LOCAL_SCAN=0; }
  [ -z "$CX_DAST_TUNNEL" ] && { echo "Warning: Optional variable \"CX_DAST_TUNNEL\" is not set" >&2; }

  [ $missing_conf_var -eq 1 ] && { echo "There are missing required authentication variables. Exiting." >&2; exit 81; }

  # Protection from bad CxOne hosts since curl errors are suppressed in later functions
  local test_base_uri=$(curl --silent --show-error "$CX_BASE_URI" -o /dev/null 2>&1)
  [ -n "$test_base_uri" ] && { echo "Error while verifying base URI:"; sed -r 's/^/ /g' <<< "$test_base_uri"; bad_var=1; }
  
  local test_base_auth_uri=$(curl --silent --show-error "$CX_BASE_AUTH_URI" -o /dev/null 2>&1)
  [ -n "$test_base_auth_uri" ] && { echo "Error while verifying base auth URI:"; sed -r 's/^/ /g' <<< "$test_base_auth_uri"; bad_var=1; }

  [ $bad_var -eq 1 ] && { echo "There are issues with some variables. Exiting." >&2; exit 81; }

  # Fix name and URI by stripping surrounding whitespace and URI-encoding them
  env_name_uri_encoded="$(printf "$CX_DAST_ENV_NAME" | tr -d '\n' | sed -r 's/^\s+//g; s/\s+$//g' | jq -sRr @uri)"
  env_domain_uri_encoded="$(printf "$CX_DAST_TARGET_URL" | tr -d '\n' | sed -r 's/^\s+//g; s/\s+$//g' | jq -sRr @uri)"
}

function _cxone_scan_is_public() {
  # If local scan mode is specified, do not treat it as public
  [ -n "$CX_DAST_LOCAL_SCAN" -a "$CX_DAST_LOCAL_SCAN" = 1 ] && return 1

  # If a tunnel is specified, treat it as a public scan
  [ -n "$CX_DAST_TUNNEL" ] && return 0

  [ "$is_public" = 1 ] && return 1

  # In all other conditions, treat it as internal
  return 0
}

function _cxone_parse_apikey() {
  local key_info="$(cut -d. -f2 <<< "$CX_APIKEY" | base64 -d)"
  if [ $? -ne 0 ]; then
    echo "Error: Failed to parse out key data" >&2
    return 1
  fi

  local issue_url=$(jq -r .iss <<< "$key_info")
  
  export CX_CLIENT_ID=$(jq -r .azp <<< "$key_info")
  echo "[API Key Parse] clientId: $CX_CLIENT_ID"
  
  export CX_CLIENT_SECRET=$CX_APIKEY
  echo "[API Key Parse] clientSecret: [redacted]"
  
  export CX_TENANT=$(grep -Po '[^/]+$' <<< "$issue_url")
  echo "[API Key Parse] tenant: $CX_TENANT"
  
  export CX_BASE_AUTH_URI=$(grep -Po '^https://[^/]+' <<< "$issue_url")
  echo "[API Key Parse] baseAuthUri: $CX_BASE_AUTH_URI"

  export CX_BASE_URI=$(grep -Po '^https://[^/]+' <<< "$issue_url" | sed 's/iam\./ast\./')
  echo "[API Key Parse] baseUri: $CX_BASE_URI"
}

function _cxone_dast_generate_token() {
  if [ $use_apikey -eq 1 ]; then
    echo "Generating auth token using API key" >&2
    _cxone_dast_generate_token_apikey
  else
    echo "Generating auth token using oauth client" >&2
    _cxone_dast_generate_token_oauth
  fi
}

function _cxone_dast_generate_token_apikey() {
  curl --silent --show-error --request POST \
    --url "${CX_BASE_AUTH_URI}/auth/realms/${CX_TENANT}/protocol/openid-connect/token" \
    --header 'Accept: application/json' \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data "grant_type=refresh_token&client_id=$CX_CLIENT_ID&refresh_token=$CX_CLIENT_SECRET"
}

function _cxone_dast_generate_token_oauth() {
  curl --silent --show-error --request POST \
    --url "${CX_BASE_AUTH_URI}/auth/realms/${CX_TENANT}/protocol/openid-connect/token" \
    --header 'Accept: application/json' \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data "grant_type=client_credentials&client_id=$CX_CLIENT_ID&client_secret=$CX_CLIENT_SECRET"
}

function _cxone_dast_get_access_token() {
  local gen_token=$(_cxone_dast_generate_token)
  if ! grep -q Bearer <<< "$gen_token"; then
    echo -e "Error: Failed to generate token:\n$gen_token" >&2
    exit 81
  fi
  access_token=$(jq -r .access_token <<< "$gen_token")
}

function _cxone_dast_get_env() {
  local target_environment_id=""

  if [ -n "$1" ]; then
    target_environment_id="$1"
  elif [ -n "$environment_id" ]; then
    target_environment_id="$environment_id"
  else
    echo "No target environment ID set" >&2
    return 1
  fi

  echo "Getting details for: ${target_environment_id}" >&2

  environment_details="$(curl --silent --show-error --request GET \
    --url "${CX_BASE_URI}/api/dast/scans/environment/${target_environment_id}" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}")"
}

function _cxone_dast_check_for_env() {
  search_for_environment=$(
    curl --silent --show-error --globoff --request GET \
      --url "${CX_BASE_URI}/api/dast/scans/environments?match[domain]=${env_name_uri_encoded}&match[url]=${env_domain_uri_encoded}" \
      --header 'Accept: text/plain; charset=utf-8' \
      --header "Authorization: Bearer $access_token" \
      --header 'Content-Type: application/json' \
      --header "CorrelationId: ${CORRELATION_ID}"
  )
  
  [ "$CX_DEBUG" = 1 ] && { 
    echo "_cxone_dast_check_for_env() env_name_uri_encoded: $env_name_uri_encoded"
    echo "_cxone_dast_check_for_env() env_domain_uri_encoded: $env_domain_uri_encoded"
    echo "_cxone_dast_check_for_env() output: $search_for_environment"
  }

  if [ -n "$search_for_environment" ]; then
    matched_environments=$(jq -r .totalItems <<< "$search_for_environment")
    if [ "$matched_environments" -eq 1 ]; then
      environment_id=$(jq -r .environments[0].environmentId <<< "$search_for_environment")
      is_public=$(jq -r .environments[0].isPublic <<< "$search_for_environment")
      echo "Retrieved env info [ID: $environment_id][Public: $is_public]"
    elif [ "$matched_environments" -gt 1 ]; then
      echo "Error: Matched too many environments" >&2
      jq . <<< "$search_for_environment"
      exit 82
    fi
  fi
}

function _cxone_dast_create_env_web() {
  curl --silent --show-error --request POST \
    --url "${CX_BASE_URI}/api/dast/scans/environment" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data "{
      \"domain\": \"$CX_DAST_ENV_NAME\",
      \"url\": \"$CX_DAST_TARGET_URL\",
      \"scanType\": \"DAST\",
      \"projectIds\": [],
      \"tags\": [],
      \"groups\": [],
      \"isPublic\": $(_cxone_scan_is_public && echo "true" || echo "false"),
      \"hasAuth\": false
    }"
}

function _cxone_dast_create_env_api() {
  curl --silent --show-error --request POST \
    --url "${CX_BASE_URI}/api/dast/scans/environment" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data "{
      \"domain\": \"$CX_DAST_ENV_NAME\",
      \"url\": \"$CX_DAST_TARGET_URL\",
      \"scanType\": \"DASTAPI\",
      \"projectIds\": [],
      \"tags\": [],
      \"groups\": [],
      \"isPublic\": $(_cxone_scan_is_public && echo "true" || echo "false"),
      \"hasAuth\": false
    }"
}

function _cxone_dast_start_auth_session() {
  auth_session_id=$(uuidgen)
  echo "Setting env to not use auth (Session ID: $auth_session_id)"

  echo "Starting auth session"
  local start_auth_session=$(curl --silent --show-error --request POST \
    --url "${CX_BASE_URI}/api/dast/scans/authSession" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data '{"EnvironmentID":"'$environment_id'","UUID":"'$auth_session_id'","SessionType":"PLATFORM","URL":"'$CX_DAST_TARGET_URL'","Method":"NO_AUTH"}'
  )

  if [ "$start_auth_session" != "null" ]; then
    _cxone_dast_end_auth_session
    echo "Error: Got unexpected result when starting auth session" >&2
    echo $start_auth_session >&2
    exit 84
  fi
}

function _cxone_dast_end_auth_session() {
  auth_session_id=""
}

function _cxone_dast_set_env_noauth() {
  _cxone_dast_start_auth_session

  echo "Disabling auth"
  local disable_env_auth=$(curl --silent --show-error --request PUT \
    --url "${CX_BASE_URI}/api/dast/scans/authSession/${environment_id}/noAuth" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data '{"UUID":"'$auth_session_id'"}'
  )

  if [ "$disable_env_auth" != "null" ]; then
    _cxone_dast_end_auth_session
    echo "Error: Got unexpected result when setting no auth" >&2
    echo $disable_env_auth >&2
    exit 84
  fi
}

function _cxone_dast_update_openapi() {
  _cxone_dast_get_env

  local lastSessionId=$(jq -r .lastAuthUUID <<< "$environment_details")

  if [ -z "$lastSessionId" ]; then
    echo "There's no previous auth session"
    _cxone_dast_start_auth_session
    lastSessionId="$auth_session_id"
  fi

  if ! _cxone_dast_get_api_files "$lastSessionId"; then
    exit 1
  fi
}

function _cxone_dast_get_api_files() {
  if [ -z "$1" ]; then
    echo "_cxone_dast_get_api_files(): No session ID was provided" >&2
    return 1
  fi

  local lastSessionId="$1"

  update_file=$(_cxone_dast_upload_openapi "$lastSessionId")

  if ! jq . <<< "$update_file" >/dev/null 2>/dev/null; then
    echo "Upload failed: $update_file" >&2
    exit 2
  fi
  
  local get_api_files=$(curl --silent --show-error --request GET \
    --url "${CX_BASE_URI}/api/dast/scans/authSession/${environment_id}/apiFilesData?authSessionUUID=${lastSessionId}" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}"
  )

  echo "OpenAPI file was successfully updated"

  echo "Using OpenAPI definition file(s):"
  jq -r .apiFiles[].apiFileName <<< "$get_api_files" | sed -r 's/^/ - /g'
}

function _cxone_dast_validate_openapi() {
  local validate_api_file=$(curl --silent --show-error --request PUT \
    --url "${CX_BASE_URI}/api/dast/scans/authSession/apiFile/validate" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --form APIType=OPENAPI \
    --form APIFile="$1"
  )
}

function _cxone_dast_upload_openapi() {
  if [ -z "$1" ]; then
    echo "_cxone_dast_upload_openapi(): No session ID was provided" >&2
    return 1
  fi

  local lastSessionId="$1"
  local filePath=""

  if [ -n "$CX_DAST_OPENAPI_PATH" ]; then
    filePath="$CX_DAST_OPENAPI_PATH"
  elif [ -n "$CX_DAST_OPENAPI_URL" ]; then
    # Since we don't know whether the API file will be a .json or .yaml, download the file
    # into a temporary directory, then find the file afterwards. This addes the benefit of
    # restricting the file types to being a .json or .yaml file.
    local tmpDir=$(mktemp -d)
    cd "$tmpDir"
    wget --content-disposition "$CX_DAST_OPENAPI_URL"
    local findDownloadedFile="$(find "$PWD" -name '*.json' -o -name '*.yaml')"
    cd -
    [ -f "$findDownloadedFile" ] && CX_DAST_OPENAPI_PATH="$downloaded_file"
  fi

  if [ -z "$CX_DAST_OPENAPI_PATH" ]; then
    echo "_cxone_dast_upload_openapi(): OpenAPI file was not specified" >&2
    return 1
  fi

  if [ ! -f "$CX_DAST_OPENAPI_PATH" ]; then
    echo "_cxone_dast_upload_openapi(): OpenAPI file was not found at path \"$CX_DAST_OPENAPI_PATH\"" >&2
    return 1
  fi

  curl --silent --show-error --request PUT \
    --url "${CX_BASE_URI}/api/dast/scans/authSession/apiFiles" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --form EnvironmentID=$environment_id \
    --form AuthSessionUUID="$lastSessionId" \
    --form files="@${filePath}" \
    --form apiTypes=OPENAPI \
    --form apiVariables="" \
    --form apiUrls=""
}

function _cxone_dast_set_env_tunnel() {
  echo "Setting env to use tunnel \"$CX_DAST_TUNNEL\""
  
  local get_tunnels=$(curl --silent --show-error --request GET \
    --url "${CX_BASE_URI}/api/dast/scans/tunnels" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header "CorrelationId: ${CORRELATION_ID}"
  )

  selected_tunnel=$(jq -r ".tunnels[] | select(.name == \""$CX_DAST_TUNNEL"\")" <<< "$get_tunnels" 2>/dev/null)
  
  if [ -z "$selected_tunnel" ]; then
    echo "Error: Could not find tunnel \"$CX_DAST_TUNNEL\"" >&2
    exit 84
  fi

  local tunnel_id=$(jq -r ".id" <<< "$selected_tunnel")
  
  local update_tunnel=$(curl --silent --show-error --request PUT \
    --url "${CX_BASE_URI}/api/dast/scans/environment" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data '{"environmentID":"'$environment_id'","tunnelId":"'$tunnel_id'"}'
  )

  if [[ "$update_tunnel" =~ success ]]; then
    echo "Updated tunnel to use \"$CX_DAST_TUNNEL\""
  else
    echo "Error: $update_tunnel" >&2
    exit 84
  fi
}


function verify_uuid_format() {
  grep -qP "[a-f0-9]{8}\-([a-f0-9]{4}\-){3}[a-f0-9]{12}" <<< "$1"
}

function _cxone_dast_run_cloud_scan() {
  # run_scan returns the scan ID when it executes correctly
  local run_scan=$(curl --silent --show-error --request POST \
    --url "${CX_BASE_URI}/api/dast/scans/publicScan" \
    --header "Authorization: Bearer $access_token" \
    --header "Content-type: application/json" \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data '{"environmentId":"'$environment_id'"}')

  if verify_uuid_format "$run_scan"; then
    cloud_scan_running=1
    echo "Scan is now running in the background. (ID: $run_scan)"
    echo "Go to ${CX_BASE_URI}/applicationsAndProjects/environments/${environment_id}/overview?tab=scan-history to check its progress"

    # Wait for scan to complete
    echo "Watching scan status. Script will check every $scan_status_interval seconds"
    while [ $cloud_scan_running -eq 1 -a $watch_cloud_scan -eq 1 ]; do
      watch_scan $run_scan

      # Has the conditional to prevent the timer from triggering on the last run
      [ $cloud_scan_running -eq 1 ] && sleep $scan_status_interval
    done

    if [ $cloud_scan_success -eq 1 ]; then
      parse_online_results $run_scan
    else
      echo "Error getting scan results. Scan ended in: $cloud_scan_status"
      final_exit_code=1
    fi
  else
    echo "Error trying to start scan: $run_scan"
    exit 810
  fi
}

function _cxone_dast_run_local_scan() {
  echo "Running private scan"

  echo "Checking docker requirement"
  which docker >/dev/null 2>/dev/null || { echo "Error: docker is not available on this system"; exit 85; }

  local temp_dir=$(mktemp -d)
  local -a additional_dast_cli_args=()

  # Add custom token to arguments
  if [ $use_jwt_token -eq 1 ]; then
    generate_jwt_token
    additional_dast_cli_args+=("--custom-headers" "[{\"header\": \"Authorization\", \"value\": \"$jwt_token\"}]")
  fi

  # Add dast failure threshold
  if [ -n "$CX_DAST_FAIL_THRESHOLD" ]; then
    additional_dast_cli_args+=("--fail-on" "$CX_DAST_FAIL_THRESHOLD")
  fi

  # Use tunnel
  if [ -n "$CX_DAST_TUNNEL" ]; then
    additional_dast_cli_args+=("--tunnel-name=\"$CX_DAST_TUNNEL\"")
  fi

  # Display additional args
  if [ "$CX_DEBUG" = 1 ]; then
    echo "_cxone_dast_run_local_scan() additional_dast_cli_args: ${additional_dast_cli_args[@]}"
  fi

  # Run the scan using the pipeline resources
  docker run --pull=always \
    -v $temp_dir:/tmp \
    -e CX_CLIENT_ID="$CX_CLIENT_ID" \
    -e CX_CLIENT_SECRET="$CX_CLIENT_SECRET" \
    checkmarx/dast:latest scan \
    --tenant="$CX_TENANT" \
    --environment-id=$environment_id \
    --base-auth-uri="$CX_BASE_AUTH_URI" \
    --base-url="$CX_BASE_URI" \
    --output=/tmp \
    --is-cloud-scan=false \
    --verbose "${additional_dast_cli_args[@]}" | tee "$temp_dir/docker.log"

  final_exit_code=$?

  parse_file_results $temp_dir
}

function watch_scan() {
  local scan_id="$1"
  local get_scan=$(curl --silent --show-error \
    --url "${CX_BASE_URI}/api/dast/scans/scan/$scan_id" \
    --header "Authorization: Bearer $access_token" \
    --header "CorrelationId: ${CORRELATION_ID}")

  if [[ "$get_scan" =~ Unauthorized ]]; then
    _cxone_dast_get_access_token
    watch_scan $scan_id
    return
  fi

  cloud_scan_status="$(jq -r .statistics <<< "$get_scan")"
  echo "[$(date)] Scan status is: $cloud_scan_status"

  # Mark the scan as no longer running
  case "$cloud_scan_status" in
    Partial|Completed)
      cloud_scan_running=0
      cloud_scan_success=1
      ;;
    New|Running|Uploading)
      # Do nothing
      ;;
    *)
      cloud_scan_running=0
      ;;
    esac
}

function parse_file_results() {
  local output_dir="$1"
  local scan_id

  if [ -f "$output_dir/docker.log" ]; then
    scan_id="$(grep scanId "$output_dir/docker.log" | grep "Starting scan" | jq -r .scanId)"
    
    # Update token, as it may have expired by the end of the scan
    _cxone_dast_get_access_token
    parse_online_results "$scan_id"
  else
    echo "Warning: Was not able to find scan ID. Detailed results will not be shown." >&2
  fi
}

function parse_online_results() {
  local scan_id="$1"

  local get_scan=$(curl --silent --show-error \
    --url "${CX_BASE_URI}/api/dast/scans/scan/$scan_id" \
    --header "Authorization: Bearer $access_token" \
    --header "CorrelationId: ${CORRELATION_ID}")

  local risk_results="$(jq -r .alertRiskLevel <<< "$get_scan")"
  echo -e "\n\nResults: $risk_results"
  check_break_build "$risk_results"
}

function check_break_build() {
  local risk_results="$1"
  
  local results_critical=$(jq .criticalCount <<< "$risk_results")
  local results_high=$(jq .highCount <<< "$risk_results")
  local results_medium=$(jq .mediumCount <<< "$risk_results")
  local results_low=$(jq .lowCount <<< "$risk_results")
  local results_info=$(jq .infoCount <<< "$risk_results")

  case "$CX_DAST_FAIL_THRESHOLD" in
    all|info)
      [ $results_critical -gt 0 ] && fail_at_threshold critical
      [ $results_high -gt 0 ] && fail_at_threshold high
      [ $results_medium -gt 0 ] && fail_at_threshold medium
      [ $results_low -gt 0 ] && fail_at_threshold low
      [ $results_info -gt 0 ] && fail_at_threshold info
      ;;
    low)
      [ $results_critical -gt 0 ] && fail_at_threshold critical
      [ $results_high -gt 0 ] && fail_at_threshold high
      [ $results_medium -gt 0 ] && fail_at_threshold medium
      [ $results_low -gt 0 ] && fail_at_threshold low
      ;;
    medium)
      [ $results_critical -gt 0 ] && fail_at_threshold critical
      [ $results_high -gt 0 ] && fail_at_threshold high
      [ $results_medium -gt 0 ] && fail_at_threshold medium
      ;;
    high)
      [ $results_critical -gt 0 ] && fail_at_threshold critical
      [ $results_high -gt 0 ] && fail_at_threshold high
      ;;
    critical)
      [ $results_critical -gt 0 ] && fail_at_threshold critical
      ;;
  esac

}

function fail_at_threshold() {
  echo "Warning: Severity $1 exceeded threshold" >&2
  # Set exit code to 1 if it's succeeding. This helps in situations where --fail-on doesn't work
  [ $final_exit_code -eq 0 ] && final_exit_code=1
}

function _cxone_dast_main() {
  local access_token

  _variable_sanity_check

  echo "Updating auth token"
  _cxone_dast_get_access_token
  echo "Auth token updated"

  echo "Checking for existing env"
  _cxone_dast_check_for_env

  if [ -n "$environment_id" ]; then
    if ! verify_uuid_format "$environment_id"; then
      echo "Error: Environment ID is invalid!" >&2
      echo "Returned: $environment_id" >&2
      exit 83
    fi
  else
    echo "No existing env. Creating."

    if [ -n "$CX_DAST_OPENAPI_PATH" -o -n "$CX_DAST_OPENAPI_URL" ]; then
      environment_id=$(_cxone_dast_create_env_api)
    else
      environment_id=$(_cxone_dast_create_env_web)
    fi

    if ! verify_uuid_format "$environment_id"; then
      echo "Error: Environment ID is invalid!" >&2
      echo "Returned: $environment_id" >&2
      exit 83
    fi

    _cxone_dast_set_env_noauth
    
    _cxone_dast_check_for_env # Refresh env status from CxOne
  fi

  # The tunnel can be used for both cloud and CLI-based (local) scans, so this should be left here
  if [ -n "$CX_DAST_TUNNEL" ]; then
    echo "Setting up tunnel"
    _cxone_dast_set_env_tunnel
  fi

  if [ -n "$CX_DAST_OPENAPI_PATH" -o -n "$CX_DAST_OPENAPI_URL" ]; then
    echo "Setting up OpenAPI"
    _cxone_dast_update_openapi
  fi

  if ! _cxone_scan_is_public; then
    [ "$CX_DAST_LOCAL_SCAN" = 1 ] && echo "CX_DAST_LOCAL_SCAN is enabled. Running as local DAST-CLI scan."
    _cxone_dast_run_local_scan
  else
    echo "Scan env is configured to be a public scan. Running scan using CxOne as the initiator."
    _cxone_dast_run_cloud_scan
  fi

  echo "Exiting with exit code $final_exit_code"
  exit $final_exit_code
}

_cxone_dast_main
