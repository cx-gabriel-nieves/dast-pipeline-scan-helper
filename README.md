# dast-pipeline-scan-helper
BASH script to automate DAST environment creation and scanning.

Given some environment variables, it will execute a scan, creating an environment if it doesn't exist.

The environment is matched by name (CX_DAST_ENV_NAME) and scan URL (CX_DAST_TARGET_URL).

Additional configurations can be found at the top of the script.

## JWT
For web applications that require tokens to be generated prior to scan, there is a generate_jwt_token() function available which runs before a scan and saved to the `jwt_token` variable. The function needs to be manually adjusted in the file itself to fit the application.

The `jwt_token` variable is then used in the "Authorization" header of the scan.

This requires `use_jwt_token` in the script to be set to 1.
