#!/bin/bash

# CxOne DAST Environment and Scan Initation Script
# 
#  The following script will create an environment if it doesn't exist, then initiate a scan.
#  If the environment already exists, it will simply initiate a scan.
# 
#  The environment that is created will use the repository name
# 
# - This is intended for running scans on environments that are either set up or don't need authentication to be set up
# - If authentication is needed, the environment should be created in the CxOne UI
# - This script should be run under an OS with bash (i.e. ubuntu, fedora)
# - This script is set up to be used with oauth client authentication

# Required pipeline vars:
# - CX_CLIENT_ID - CxOne oauth client_id
# - CX_CLIENT_SECRET - CxOne oauth client_secret
# - CX_TENANT - CxOne tenant name
# - CX_BASE_URI - the link to cxone (i.e. https://ast.checkmarx.net, https://us.ast.checkmarx.net)
# - CX_BASE_AUTH_URI - the link to cxone (i.e. https://iam.checkmarx.net, https://us.iam.checkmarx.net)
# - CX_DAST_TARGET_URL - web application url
# - CX_DAST_TUNNEL - tunnel name to use for dast scan. setting this will change the scan to use a private scan
#                  - [!!] set CX_DAST_TUNNEL to "0" to disable tunneling
#                  - when using a tunnel, it should have been created in CxOne UI in advance
#                  - if a scan was initially set up to be public and a tunnel is added afterwards, the scan will be initiated through CLI
# - CX_DAST_LOCAL_SCAN - set to 1 to use CLI-based scan even if public scanning is available

# ----- TRY NOT TO MAKE CHANGES BELOW THIS LINE -----

# Global variable declarations
declare access_token=""
declare environment_id=""
declare is_public=""
declare env_name_uri_encoded=""
declare env_domain_uri_encoded=""

function _variable_sanity_check() {
  local missing_var=0
  local bad_var=0
  
  [ -n "$(Build.Repository.Name)" ] || { echo "Error: Script does not appear to be running in an Azure pipeline" >&2; missing_var=1; }

  # I wish I could just write a loop for this but due to AD pipline limitations, I can't
  [ -n "$(CX_CLIENT_ID)" ] || { echo "Error: Required variable \"CX_CLIENT_ID\" is not set" >&2; missing_var=1; }
  [ -n "$(CX_CLIENT_SECRET)" ] || { echo "Error: Required variable \"CX_CLIENT_SECRET\" is not set" >&2; missing_var=1; }
  [ -n "$(CX_TENANT)" ] || { echo "Error: Required variable \"CX_TENANT\" is not set" >&2; missing_var=1; }
  [ -n "$(CX_BASE_URI)" ] || { echo "Error: Required variable \"CX_BASE_URI\" is not set" >&2; missing_var=1; }
  [ -n "$(CX_BASE_AUTH_URI)" ] || { echo "Error: Required variable \"CX_BASE_AUTH_URI\" is not set" >&2; missing_var=1; }
  [ -n "$(CX_DAST_TARGET_URL)" ] || { echo "Error: Required variable \"CX_DAST_TARGET_URL\" is not set" >&2; missing_var=1; }
  [ -n "$(CX_DAST_TUNNEL)" ] || { echo "Error: Required variable \"CX_DAST_TUNNEL\" is not set" >&2; missing_var=1; }
  [ -n "$(CX_DAST_LOCAL_SCAN)" ] || { echo "Error: Required variable \"CX_DAST_LOCAL_SCAN\" is not set" >&2; missing_var=1; }

  [ $missing_var -eq 1 ] && { echo "There are missing required variables. Exiting." >&2; exit 1; }

  # Protection from bad CxOne hosts since curl errors are suppressed in later functions
  local test_base_uri=$(curl --silent --show-error "$(CX_BASE_URI)" -o /dev/null 2>&1)
  [ -n "$test_base_uri" ] && { echo "Error while verifying base URI:"; sed -r 's/^/ /g' <<< "$test_base_uri"; bad_var=1; }
  
  local test_base_auth_uri=$(curl --silent --show-error "$(CX_BASE_AUTH_URI)" -o /dev/null 2>&1)
  [ -n "$test_base_auth_uri" ] && { echo "Error while verifying base auth URI:"; sed -r 's/^/ /g' <<< "$test_base_auth_uri"; bad_var=1; }

  [ $bad_var -eq 1 ] && { echo "There are issues with some variables. Exiting." >&2; exit 1; }

  # URI-encode vars
  env_name_uri_encoded="$(printf "$(Build.Repository.Name)" | jq -sRr @uri)"
  env_domain_uri_encoded="$(printf "$(CX_DAST_TARGET_URL)" | jq -sRr @uri)"
}

function _cxone_dast_generate_token() {
  curl --silent --show-error --request POST \
    --url "$(CX_BASE_AUTH_URI)/auth/realms/$(CX_TENANT)/protocol/openid-connect/token" \
    --header 'Accept: application/json' \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data "grant_type=client_credentials&client_id=$(CX_CLIENT_ID)&client_secret=$(CX_CLIENT_SECRET)"
}

function _cxone_dast_get_access_token() {
  local gen_token=$(_cxone_dast_generate_token)
  if ! grep -q Bearer <<< "$gen_token"; then
    echo -e "Failed to generate token:\n$gen_token" >&2
    exit 1
  fi
  access_token=$(jq -r .access_token <<< "$gen_token")
}

function _cxone_dast_check_for_env() {
  search_for_environment=$(
    curl --silent --show-error --globoff --request GET \
      --url "$(CX_BASE_URI)/api/dast/scans/environments?match[domain]=${env_name_uri_encoded}&match[url]=${env_domain_uri_encoded}" \
      --header 'Accept: text/plain; charset=utf-8' \
      --header "Authorization: Bearer $access_token" \
      --header 'Content-Type: application/json' \
      --header "CorrelationId: ${CORRELATION_ID}"
  )
  
  if [ -n "$search_for_environment" ]; then
    matched_environments=$(jq -r .totalItems <<< "$search_for_environment")
    if [ "$matched_environments" -eq 1 ]; then
      environment_id=$(jq -r .environments[0].environmentId <<< "$search_for_environment")
      is_public=$(jq -r .environments[0].isPublic <<< "$search_for_environment")
      echo "Retrieved env info [ID: $environment_id][Public: $is_public]"
      [ -n "$CX_DEBUG" ] && echo $search_for_environment
    elif [ "$matched_environments" -gt 1 ]; then
      echo "Matched too many environments" >&2
      jq . <<< "$search_for_environment"
      exit 2
    fi
  fi
}

function _cxone_dast_create_env() {
  curl --silent --show-error --request POST \
    --url "$(CX_BASE_URI)/api/dast/scans/environment" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data "{
      \"domain\": \"$(Build.Repository.Name)\",
      \"url\": \"$(CX_DAST_TARGET_URL)\",
      \"scanType\": \"DAST\",
      \"projectIds\": [],
      \"tags\": [],
      \"groups\": [],
      \"isPublic\": $([ "$(CX_DAST_TUNNEL)" = "0" ] && echo "true" || echo "false"),
      \"hasAuth\": false
    }"
}

function _cxone_dast_set_env_noauth() {
  local auth_session_id=$(uuidgen)
  echo "Setting env to not use auth (Session ID: $auth_session_id)"

  echo "Starting auth session"
  local start_auth_session=$(curl --silent --show-error --request POST \
    --url "$(CX_BASE_URI)/api/dast/scans/authSession" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data '{"EnvironmentID":"'$environment_id'","UUID":"'$auth_session_id'","SessionType":"PLATFORM","URL":"'$(CX_DAST_TARGET_URL)'","Method":"NO_AUTH"}'
  )

  if [ "$start_auth_session" != "null" ]; then
    echo "Error: Got unexpected result when starting auth session" >&2
    echo $start_auth_session >&2
    exit 4
  fi

  echo "Disabling auth"
  local disable_env_auth=$(curl --silent --show-error --request PUT \
    --url "$(CX_BASE_URI)/api/dast/scans/authSession/${environment_id}/noAuth" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data '{"UUID":"'$auth_session_id'"}'
  )

  if [ "$disable_env_auth" != "null" ]; then
    echo "Error: Got unexpected result when starting auth session" >&2
    echo $disable_env_auth >&2
    exit 4
  fi
}

function _cxone_dast_set_env_tunnel() {
  echo "Setting env to use tunnel"
  
  local get_tunnels=$(curl --silent --show-error --request GET \
    --url "$(CX_BASE_URI)/api/dast/scans/tunnels" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header "CorrelationId: ${CORRELATION_ID}"
  )

  selected_tunnel=$(jq -r ".tunnels[] | select(.name == \""$(CX_DAST_TUNNEL)"\")" <<< "$get_tunnels")
  local tunnel_id=$(jq -r ".id" <<< "$selected_tunnel")
  
  local update_tunnel=$(curl --silent --show-error --request PUT \
    --url "$(CX_BASE_URI)/api/dast/scans/environment" \
    --header 'Accept: text/plain; charset=utf-8' \
    --header "Authorization: Bearer $access_token" \
    --header 'Content-Type: application/json' \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data '{"environmentID":"'$environment_id'","tunnelId":"'$tunnel_id'"}'
  )

  if [[ "$update_tunnel" =~ success ]]; then
    echo "Updated tunnel to use \"$(CX_DAST_TUNNEL)\""
  else
    echo "Error: $update_tunnel" >&2
    exit 4
  fi
}


function verify_uuid_format() {
  grep -qP "[a-f0-9]{8}\-([a-f0-9]{4}\-){3}[a-f0-9]{12}" <<< "$1"
}

function _cxone_dast_run_public_scan() {
  local run_scan=$(curl --silent --show-error --request POST \
    --url "$(CX_BASE_URI)/api/dast/scans/publicScan" \
    --header "Authorization: Bearer $access_token" \
    --header "Content-type: application/json" \
    --header "CorrelationId: ${CORRELATION_ID}" \
    --data '{"environmentId":"'$environment_id'"}')

  if verify_uuid_format "$run_scan"; then
    echo "Scan is now running in the background. (ID: $run_scan)"
    echo "Go to $(CX_BASE_URI)/applicationsAndProjects/environments/${environment_id}/overview?tab=scan-history to check its progress"
  else
    echo "Error trying to start scan: $run_scan"
    exit 10
  fi
}

function _cxone_dast_run_private_scan() {
  echo "Running private scan"

  echo "Checking docker requirement"
  which docker >/dev/null 2>/dev/null || { echo "Error: docker is not available on this system"; exit 5; }

  # Run the scan using the pipeline resources 
  if [ -n "$(CX_DAST_TUNNEL)" ]; then
    echo "Initiating scan with tunnel"
    docker run --pull=always \
      -e CX_CLIENT_ID="$(CX_CLIENT_ID)" \
      -e CX_CLIENT_SECRET="$(CX_CLIENT_SECRET)" \
      checkmarx/dast:latest scan \
      --tenant="$(CX_TENANT)" \
      --environment-id=$environment_id \
      --tunnel-name="$(CX_DAST_TUNNEL)" \
      --base-auth-uri="$(CX_BASE_AUTH_URI)" \
      --base-url="$(CX_BASE_URI)" \
      --output=/tmp \
      --verbose
  else
    echo "Initiating scan"
    docker run --pull=always \
      -e CX_CLIENT_ID="$(CX_CLIENT_ID)" \
      -e CX_CLIENT_SECRET="$(CX_CLIENT_SECRET)" \
      checkmarx/dast:latest scan \
      --tenant="$(CX_TENANT)" \
      --environment-id=$environment_id \
      --base-auth-uri="$(CX_BASE_AUTH_URI)" \
      --base-url="$(CX_BASE_URI)" \
      --output=/tmp \
      --verbose
  fi
}

function _cxone_dast_main() {
  local -r CORRELATION_ID=$(uuidgen)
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
      exit 3
    fi
  else
    echo "No existing env. Creating"
    environment_id=$(_cxone_dast_create_env)

    if ! verify_uuid_format "$environment_id"; then
      echo "Error: Environment ID is invalid!" >&2
      echo "Returned: $environment_id" >&2
      exit 3
    fi

    _cxone_dast_set_env_noauth
    
    _cxone_dast_check_for_env # Refresh env status from CxOne
  fi

  if [ "$(CX_DAST_TUNNEL)" != "0" ]; then
    _cxone_dast_set_env_tunnel
  fi

  if [ "$is_public" = "false" -o "$(CX_DAST_LOCAL_SCAN)" = 1 ]; then
    [ "$(CX_DAST_LOCAL_SCAN)" = 1 ] && echo "CX_DAST_LOCAL_SCAN is enabled. Running as local DAST-CLI scan."
    _cxone_dast_run_private_scan
  else
    echo "Scan env is configured to be a public scan. Running scan using CxOne as the initiator."
    _cxone_dast_run_public_scan
  fi
}

_cxone_dast_main
