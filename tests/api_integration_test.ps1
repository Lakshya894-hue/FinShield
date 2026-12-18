param(
    [Parameter(Mandatory = $true)]
    [string]$ServerPath,

    [Parameter(Mandatory = $true)]
    [string]$AdminBootstrapPath
)

$ErrorActionPreference = "Stop"

$baseUrl = "http://127.0.0.1:8080"
$script:server = $null
$script:authToken = $null

# Always use isolated API integration data. This process does not touch finshield_db.
$env:FINSHIELD_DB_NAME = "finshield_api_test_db"

if ([string]::IsNullOrWhiteSpace($env:FINSHIELD_DB_PASSWORD)) {
    throw "FINSHIELD_DB_PASSWORD is not configured."
}

if (-not (Test-Path -LiteralPath $ServerPath)) {
    throw "API executable not found: $ServerPath"
}

if (-not (Test-Path -LiteralPath $AdminBootstrapPath)) {
    throw "Admin bootstrap executable not found: $AdminBootstrapPath"
}

Add-Type -AssemblyName System.Net.Http
$client = [System.Net.Http.HttpClient]::new()
$client.Timeout = [TimeSpan]::FromSeconds(10)

function Invoke-ApiRequest {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("GET", "POST")]
        [string]$Method,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [object]$Body = $null
    )

    $httpMethod = if ($Method -eq "POST") {
        [System.Net.Http.HttpMethod]::Post
    }
    else {
        [System.Net.Http.HttpMethod]::Get
    }

    $request = [System.Net.Http.HttpRequestMessage]::new(
        $httpMethod,
        "$baseUrl$Path"
    )

    try {
        if ($null -ne $Body) {
            $json = ConvertTo-Json -InputObject $Body -Compress
            $request.Content = [System.Net.Http.StringContent]::new(
                $json,
                [System.Text.Encoding]::UTF8,
                "application/json"
            )
        }

        if (-not [string]::IsNullOrWhiteSpace($script:authToken)) {
            $request.Headers.Authorization =
                [System.Net.Http.Headers.AuthenticationHeaderValue]::new(
                    "Bearer",
                    $script:authToken
                )
        }

        $response = $client.SendAsync($request).GetAwaiter().GetResult()
        try {
            $statusCode = [int]$response.StatusCode
            $content = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $data = $null

            if (-not [string]::IsNullOrWhiteSpace($content)) {
                $data = ConvertFrom-Json -InputObject $content
            }

            return [pscustomobject]@{
                StatusCode = $statusCode
                Data       = $data
            }
        }
        finally {
            $response.Dispose()
        }
    }
    finally {
        $request.Dispose()
    }
}

function Assert-Equal {
    param($Actual, $Expected, [string]$Description)

    if ($Actual -ne $Expected) {
        throw "$Description - Expected '$Expected', got '$Actual'."
    }

    Write-Host "[PASS] $Description"
}

function Assert-True {
    param([bool]$Condition, [string]$Description)

    if (-not $Condition) {
        throw "Failed: $Description"
    }

    Write-Host "[PASS] $Description"
}

function Start-FinShieldApi {
    $existingListener = Get-NetTCPConnection `
        -LocalAddress 127.0.0.1 `
        -LocalPort 8080 `
        -State Listen `
        -ErrorAction SilentlyContinue

    if ($existingListener) {
        throw "Port 8080 is already occupied. Stop the existing FinShield API before running integration tests."
    }

    $script:server = Start-Process `
        -FilePath $ServerPath `
        -PassThru `
        -WindowStyle Hidden

    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        $script:server.Refresh()
        if ($script:server.HasExited) {
            throw "The FinShield API process exited during startup."
        }

        try {
            $health = Invoke-ApiRequest GET "/api/health"
            if ($health.StatusCode -eq 200) {
                $ready = $true
                break
            }
        }
        catch {
            # Keep waiting for the listener to become ready.
        }

        Start-Sleep -Milliseconds 250
    }

    Assert-True $ready "API server starts"
}

function Stop-FinShieldApi {
    if ($null -ne $script:server) {
        $script:server.Refresh()
        if (-not $script:server.HasExited) {
            Stop-Process -Id $script:server.Id -Force
            $script:server.WaitForExit(10000) | Out-Null
        }

        $script:server.Dispose()
        $script:server = $null
    }

    $released = $false
    for ($i = 0; $i -lt 40; $i++) {
        $listener = Get-NetTCPConnection `
            -LocalAddress 127.0.0.1 `
            -LocalPort 8080 `
            -State Listen `
            -ErrorAction SilentlyContinue

        if (-not $listener) {
            $released = $true
            break
        }

        Start-Sleep -Milliseconds 250
    }

    return $released
}

try {
    Write-Host "`nStarting FinShield API with isolated database..."
    Start-FinShieldApi

    $health = Invoke-ApiRequest GET "/api/health"
    Assert-Equal $health.Data.status "ok" "Health endpoint"
    Assert-Equal $health.Data.service "FinShield API" "Service name"

    # -------------------------------------------------
    # Verify protected routes reject unauthenticated calls.
    # -------------------------------------------------
    $unauthorized = Invoke-ApiRequest GET "/api/analytics/summary"
    Assert-Equal $unauthorized.StatusCode 401 "Unauthenticated summary rejected"

    $unauthorized = Invoke-ApiRequest GET "/api/analytics/recipients/1"
    Assert-Equal $unauthorized.StatusCode 401 "Unauthenticated recipient lookup rejected"

    $unauthorized = Invoke-ApiRequest POST "/api/analytics/transactions" @{}
    Assert-Equal $unauthorized.StatusCode 401 "Unauthenticated transaction rejected"

    # -------------------------------------------------
    # Register a test user and promote it locally to admin.
    # Public registration itself can only create customers.
    # -------------------------------------------------
    $adminTag = [guid]::NewGuid().ToString("N").Substring(0, 10)
    $adminEmail = "api-admin.$adminTag@example.com"
    $adminUsername = "api_admin_$adminTag"
    $adminPassword = "FinShield-Admin-Test#2026"

    $registration = Invoke-ApiRequest POST "/api/auth/register" @{
        username = $adminUsername
        email    = $adminEmail
        password = $adminPassword
    }
    Assert-Equal $registration.StatusCode 201 "Admin test user registration"

    $bootstrapOutput = & $AdminBootstrapPath promote $adminEmail --confirm 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Local admin bootstrap failed: $bootstrapOutput"
    }
    Write-Host "[PASS] Local-only administrator bootstrap"

    $adminLogin = Invoke-ApiRequest POST "/api/auth/login" @{
        email    = $adminEmail
        password = $adminPassword
    }
    Assert-Equal $adminLogin.StatusCode 200 "Administrator login"
    Assert-Equal $adminLogin.Data.user.role "admin" "Administrator role returned by API"

    $adminToken = [string]$adminLogin.Data.sessionToken
    Assert-True ($adminToken.Length -eq 64) "Administrator session token format"
    $script:authToken = $adminToken

    # -------------------------------------------------
    # Record the baseline after API startup recovery.
    # -------------------------------------------------
    $baselineResult = Invoke-ApiRequest GET "/api/analytics/summary"
    Assert-Equal $baselineResult.StatusCode 200 "Authenticated baseline summary"

    $baselineSummary = $baselineResult.Data
    $baselineTotal = [long]$baselineSummary.totalSuccessfulTransactions
    $baselineRecentCount = [int]$baselineSummary.recentTransactionCount
    $baselineRecentSum = [long]$baselineSummary.recentAmountSumPaise

    # Generate unique transaction and account IDs for every run.
    $runId = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 10)
    $senderOne = [string]($runId + 501)
    $senderTwo = [string]($runId + 502)
    $senderThree = [string]($runId + 503)
    $recipientId = [string]($runId + 9001)

    # First successful transaction creates senderOne and recipient accounts.
    $first = @{
        transactionId  = [string]($runId + 1)
        senderId       = $senderOne
        receiverId     = $recipientId
        amountPaise    = "45000"
        idempotencyKey = "api-test-$runId-first"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $first
    Assert-Equal $result.StatusCode 201 "First transaction HTTP status"
    Write-Host "First transaction API response: $(ConvertTo-Json $result.Data -Compress)"
    Assert-Equal $result.Data.result "recorded" "First transaction recorded"

    # Second successful transaction to the same recipient.
    $second = @{
        transactionId  = [string]($runId + 2)
        senderId       = $senderTwo
        receiverId     = $recipientId
        amountPaise    = "55000"
        idempotencyKey = "api-test-$runId-second"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $second
    Assert-Equal $result.StatusCode 201 "Second transaction HTTP status"
    Assert-Equal $result.Data.result "recorded" "Second transaction recorded"

    # Duplicate transaction ID.
    $duplicate = @{
        transactionId  = $first.transactionId
        senderId       = $senderOne
        receiverId     = $recipientId
        amountPaise    = "99999"
        idempotencyKey = $first.idempotencyKey
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $duplicate
    Assert-Equal $result.StatusCode 200 "Duplicate HTTP status"
    Assert-Equal $result.Data.result "duplicate" "Duplicate transaction rejected"

    # Different transaction ID but same idempotency key.
    $idempotencyDuplicate = @{
        transactionId  = [string]($runId + 6)
        senderId       = $senderOne
        receiverId     = $recipientId
        amountPaise    = "30000"
        idempotencyKey = $first.idempotencyKey
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $idempotencyDuplicate
    Assert-Equal $result.StatusCode 200 "Idempotency duplicate HTTP status"
    Assert-Equal $result.Data.result "duplicate" "Duplicate idempotency key rejected"

    # High-value payments receive a Medium risk score and are recorded with monitoring.
    $highValue = @{
        transactionId = [string]($runId + 3)
        senderId      = $senderThree
        receiverId    = [string]($runId + 9003)
        amountPaise   = "5000000"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $highValue
    Assert-Equal $result.StatusCode 201 "Medium-risk transaction HTTP status"
    Assert-Equal $result.Data.result "recorded" "Medium-risk transaction recorded"
    Assert-Equal $result.Data.riskScore 25 "High-value rule risk score"
    Assert-Equal $result.Data.riskLevel "Medium" "High-value rule risk level"
    Assert-Equal $result.Data.recommendedAction "Monitor" "High-value action"
    Assert-Equal $result.Data.triggeredRules.Count 1 "High-value rule returned"

    # Repeating the same high-value payment adds the repeated-payment rule.
    # Combined risk is 55 (High), so the transaction is held for manual review.
    $highValueRepeat = @{
        transactionId = [string]($runId + 4)
        senderId      = $senderThree
        receiverId    = [string]($runId + 9003)
        amountPaise   = "5000000"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $highValueRepeat
    Assert-Equal $result.StatusCode 202 "High-risk transaction HTTP status"
    Assert-Equal $result.Data.result "review" "High-risk transaction held for review"
    Assert-Equal $result.Data.transactionStatus "pending" "Review transaction remains pending"
    Assert-Equal $result.Data.riskScore 55 "Combined fraud risk score"
    Assert-Equal $result.Data.riskLevel "High" "Combined fraud risk level"
    Assert-Equal $result.Data.recommendedAction "Manual Review" "High-risk review action"
    Assert-Equal $result.Data.triggeredRules.Count 2 "Two fraud rules returned"

    # Check aggregate metrics and recipient estimates.
    $result = Invoke-ApiRequest GET "/api/analytics/summary"
    Assert-Equal $result.StatusCode 200 "Summary HTTP status"
    $summary = $result.Data

    $expectedTotal = [string]($baselineTotal + 3)
    $expectedRecentCount = [string]([Math]::Min(100, $baselineRecentCount + 3))

    Assert-Equal $summary.totalSuccessfulTransactions $expectedTotal "Successful transaction count"
    Assert-Equal $summary.recentTransactionCount $expectedRecentCount "Recent transaction count"

    if ($baselineRecentCount -lt 98) {
        $expectedSum = [string]($baselineRecentSum + 5100000)
        Assert-Equal $summary.recentAmountSumPaise $expectedSum "Recent amount sum"
    }

    $result = Invoke-ApiRequest GET "/api/analytics/recipients/$recipientId"
    Assert-Equal $result.StatusCode 200 "Recipient HTTP status"
    Assert-Equal $result.Data.recipientId $recipientId "Recipient ID"
    Assert-Equal $result.Data.estimatedTransactionCount "2" "Recipient frequency"
    Assert-True $result.Data.possiblySeen "Recipient Bloom Filter membership"

    # -------------------------------------------------
    # Customer account ownership checks.
    # -------------------------------------------------
    $customerTag = [guid]::NewGuid().ToString("N").Substring(0, 10)
    $customerEmail = "api-customer.$customerTag@example.com"
    $customerUsername = "api_customer_$customerTag"
    $customerPassword = "FinShield-Customer-Test#2026"

    $registration = Invoke-ApiRequest POST "/api/auth/register" @{
        username = $customerUsername
        email    = $customerEmail
        password = $customerPassword
    }
    Assert-Equal $registration.StatusCode 201 "Customer registration"

    $customerLogin = Invoke-ApiRequest POST "/api/auth/login" @{
        email    = $customerEmail
        password = $customerPassword
    }
    Assert-Equal $customerLogin.StatusCode 200 "Customer login"
    Assert-Equal $customerLogin.Data.user.role "customer" "Public registration creates customer role"

    $customerToken = [string]$customerLogin.Data.sessionToken
    $customerUserId = [string]$customerLogin.Data.user.userId

    # Successful logins never count towards the login rate limit.
    $script:authToken = $null
    $allRepeatLoginsSucceeded = $true
    for ($i = 0; $i -lt 6; $i++) {
        $repeatLogin = Invoke-ApiRequest POST "/api/auth/login" @{
            email    = $customerEmail
            password = $customerPassword
        }
        if ($repeatLogin.StatusCode -ne 200) {
            $allRepeatLoginsSucceeded = $false
        }
    }
    Assert-True $allRepeatLoginsSucceeded "Repeated successful logins are not rate limited"

    # Failed logins are still limited: five failures, then 429.
    $unknownEmail = "nobody-$runId@example.com"
    for ($i = 0; $i -lt 5; $i++) {
        $failedLogin = Invoke-ApiRequest POST "/api/auth/login" @{
            email    = $unknownEmail
            password = "WrongPassword123!"
        }
        Assert-Equal $failedLogin.StatusCode 401 "Failed login $($i + 1) returns 401"
    }
    $failedLogin = Invoke-ApiRequest POST "/api/auth/login" @{
        email    = $unknownEmail
        password = "WrongPassword123!"
    }
    Assert-Equal $failedLogin.StatusCode 429 "Sixth failed login is rate limited"

    $script:authToken = $customerToken

    $blockedTransaction = @{
        transactionId = [string]($runId + 7)
        senderId      = $senderOne
        receiverId    = $recipientId
        amountPaise   = "10000"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $blockedTransaction
    Assert-Equal $result.StatusCode 403 "Unlinked customer cannot submit transactions"

    $result = Invoke-ApiRequest GET "/api/analytics/recipients/$recipientId"
    Assert-Equal $result.StatusCode 403 "Customer cannot inspect another account's recipient analytics"

    $result = Invoke-ApiRequest POST "/api/admin/users/$customerUserId/link-account" @{
        accountId = $senderOne
    }
    Assert-Equal $result.StatusCode 403 "Customer cannot link payment accounts"

    # An administrator links the existing senderOne account to this customer.
    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/users/$customerUserId/link-account" @{
        accountId = $senderOne
    }
    Assert-Equal $result.StatusCode 200 "Administrator links payment account"

    # Session validation reloads the current account link from MySQL.
    $script:authToken = $customerToken
    $customerMe = Invoke-ApiRequest GET "/api/auth/me"
    Assert-Equal $customerMe.StatusCode 200 "Linked customer session remains valid"
    Assert-Equal $customerMe.Data.user.accountId $senderOne "Linked account appears in session identity"

    # A customer can submit only from their linked sender account.
    $ownedTransaction = @{
        transactionId = [string]($runId + 8)
        senderId      = $senderOne
        receiverId    = [string]($runId + 9002)
        amountPaise   = "10000"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $ownedTransaction
    Assert-Equal $result.StatusCode 201 "Customer may submit from linked account"
    Assert-Equal $result.Data.result "recorded" "Customer transaction passes fraud assessment"
    $expectedTotal = [string]([long]$expectedTotal + 1)

    $spoofedTransaction = @{
        transactionId = [string]($runId + 9)
        senderId      = $senderTwo
        receiverId    = [string]($runId + 9002)
        amountPaise   = "10000"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $spoofedTransaction
    Assert-Equal $result.StatusCode 403 "Customer cannot spoof another sender account"

    $result = Invoke-ApiRequest GET "/api/analytics/recipients/$senderOne"
    Assert-Equal $result.StatusCode 200 "Customer may inspect their own linked account metrics"

    $result = Invoke-ApiRequest GET "/api/analytics/recipients/$recipientId"
    Assert-Equal $result.StatusCode 403 "Customer recipient analytics remain account-scoped"

    $result = Invoke-ApiRequest GET "/api/analytics/summary"
    Assert-Equal $result.StatusCode 200 "Authenticated customer may read aggregate dashboard summary"

    # Return to admin identity for the remaining admin-wide checks.
    $script:authToken = $adminToken

    # Invalid zero amount.
    $zero = @{
        transactionId = [string]($runId + 10)
        senderId      = $senderOne
        receiverId    = [string]($runId + 9010)
        amountPaise   = "0"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $zero
    Assert-Equal $result.StatusCode 422 "Zero amount rejected"

    # The API rejects any client-supplied status, even a valid-looking one.
    $clientStatus = @{
        transactionId = [string]($runId + 11)
        senderId      = $senderOne
        receiverId    = [string]($runId + 9011)
        amountPaise   = "10000"
        status        = "success"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $clientStatus
    Assert-Equal $result.StatusCode 400 "Client-supplied transaction status rejected"

    # A payment from an account to itself is rejected.
    $selfPayment = @{
        transactionId = [string]($runId + 12)
        senderId      = $senderOne
        receiverId    = $senderOne
        amountPaise   = "10000"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $selfPayment
    Assert-Equal $result.StatusCode 422 "Self-payment rejected"

    # ------------------------------------------------------------
    # Milestone 30: fraud blacklist
    # ------------------------------------------------------------
    $blacklistedAccount = [string]($runId + 9200)

    $script:authToken = $null
    $result = Invoke-ApiRequest POST "/api/admin/blacklist" @{
        accountId = $blacklistedAccount
        reason    = "Integration test mule account"
    }
    Assert-Equal $result.StatusCode 401 "Unauthenticated blacklist request rejected"

    $script:authToken = $customerToken
    $result = Invoke-ApiRequest POST "/api/admin/blacklist" @{
        accountId = $blacklistedAccount
        reason    = "Integration test mule account"
    }
    Assert-Equal $result.StatusCode 403 "Customer cannot blacklist accounts"

    $result = Invoke-ApiRequest GET "/api/admin/blacklist"
    Assert-Equal $result.StatusCode 403 "Customer cannot view the blacklist"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/blacklist" @{
        accountId = $blacklistedAccount
    }
    Assert-Equal $result.StatusCode 400 "Blacklist request without a reason rejected"

    $result = Invoke-ApiRequest POST "/api/admin/blacklist" @{
        accountId = $blacklistedAccount
        reason    = "Integration test mule account"
    }
    Assert-Equal $result.StatusCode 201 "Administrator blacklists an account"

    $result = Invoke-ApiRequest POST "/api/admin/blacklist" @{
        accountId = $blacklistedAccount
        reason    = "Integration test mule account"
    }
    Assert-Equal $result.StatusCode 409 "Duplicate blacklist entry rejected"

    $result = Invoke-ApiRequest GET "/api/admin/blacklist"
    Assert-Equal $result.StatusCode 200 "Administrator lists the blacklist"
    $listed = @($result.Data.accounts | Where-Object { $_.accountId -eq $blacklistedAccount })
    Assert-Equal $listed.Count 1 "Blacklisted account appears in the list"

    $toBlacklisted = @{
        transactionId = [string]($runId + 20)
        senderId      = [string]($runId + 9100)
        receiverId    = $blacklistedAccount
        amountPaise   = "10000"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $toBlacklisted
    Assert-Equal $result.StatusCode 202 "Payment to blacklisted account held"
    Assert-Equal $result.Data.riskLevel "Critical" "Blacklisted payment is Critical risk"
    $blacklistRules = @($result.Data.triggeredRules | Where-Object { $_.rule -eq "Blacklisted Account" })
    Assert-Equal $blacklistRules.Count 1 "Blacklisted Account rule returned"

    $result = Invoke-ApiRequest GET "/api/analytics/summary"
    Assert-Equal $result.Data.totalSuccessfulTransactions $expectedTotal `
        "Invalid and client-controlled status requests did not change successful transaction count"

    $beforeRestart = $result.Data

    # -------------------------------------------------
    # Restart API and verify database-backed recovery.
    # -------------------------------------------------
    Write-Host "`nStopping FinShield API for recovery verification..."
    $released = Stop-FinShieldApi
    Assert-True $released "Previous API process stopped"

    Write-Host "`nRestarting FinShield API..."
    Start-FinShieldApi

    $afterRestartResult = Invoke-ApiRequest GET "/api/analytics/summary"
    Assert-Equal $afterRestartResult.StatusCode 200 "Recovered summary HTTP status"
    $afterRestart = $afterRestartResult.Data

    $fieldsToCompare = @(
        "totalSuccessfulTransactions",
        "recentTransactionCount",
        "recentAmountSumPaise",
        "recentAverageAmountPaise",
        "recentMinimumAmountPaise",
        "recentMaximumAmountPaise",
        "lifetimeMedianAmountPaise"
    )

    foreach ($field in $fieldsToCompare) {
        Assert-Equal $afterRestart.$field $beforeRestart.$field "Analytics recovery: $field"
    }

    $recipientAfterRestart = Invoke-ApiRequest GET "/api/analytics/recipients/$recipientId"
    Assert-Equal $recipientAfterRestart.StatusCode 200 "Recipient recovery HTTP status"
    Assert-Equal $recipientAfterRestart.Data.estimatedTransactionCount "2" "Recipient frequency after restart"
    Assert-True $recipientAfterRestart.Data.possiblySeen "Recipient Bloom Filter recovery"

    # Fraud history recovery includes pending/held transactions as well as successful ones.
    $afterRestartRepeat = @{
        transactionId = [string]($runId + 12)
        senderId      = $senderThree
        receiverId    = [string]($runId + 9003)
        amountPaise   = "5000000"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $afterRestartRepeat
    Assert-Equal $result.StatusCode 202 "Fraud history is restored after restart"
    Assert-Equal $result.Data.result "review" "Recovered repeated payment is held for review"
    Assert-Equal $result.Data.riskScore 55 "Recovered fraud context produces expected risk score"

    # The blacklist is reloaded from MySQL at startup.
    $afterRestartBlacklisted = @{
        transactionId = [string]($runId + 21)
        senderId      = [string]($runId + 9101)
        receiverId    = $blacklistedAccount
        amountPaise   = "10000"
    }
    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $afterRestartBlacklisted
    Assert-Equal $result.StatusCode 202 "Blacklist survives API restart"

    $adminMe = Invoke-ApiRequest GET "/api/auth/me"
    Assert-Equal $adminMe.StatusCode 200 "Admin session survives API restart"
    Assert-Equal $adminMe.Data.user.role "admin" "Admin role survives API restart"

    # Revoke both test sessions and verify the admin token cannot be reused.
    $logout = Invoke-ApiRequest POST "/api/auth/logout"
    Assert-Equal $logout.StatusCode 200 "Admin logout"

    $revoked = Invoke-ApiRequest GET "/api/auth/me"
    Assert-Equal $revoked.StatusCode 401 "Revoked admin session rejected"

    $script:authToken = $customerToken
    $customerLogout = Invoke-ApiRequest POST "/api/auth/logout"
    Assert-Equal $customerLogout.StatusCode 200 "Customer logout"
    $script:authToken = $null

    Write-Host "`n========================================"
    Write-Host "All FinShield API authorization, fraud detection and persistence tests passed!"
    Write-Host "========================================"
}
finally {
    $script:authToken = $null
    Stop-FinShieldApi | Out-Null
    $client.Dispose()
}
