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
$script:deviceId = $null

# Milestone 34: no simulated trading during the tests, so prices only move
# when the tests trade.
$env:FINSHIELD_MARKET_SIMULATION = "off"
# Milestone 35: scans run on demand in this test.
$env:FINSHIELD_SURVEILLANCE_SCAN = "off"
# The order-rate limit (10 orders a second) is off until the restart: the
# earlier sections send orders faster than a person would. It is switched
# on for the restarted API and tested in the Milestone 35 section.
$env:FINSHIELD_ORDER_RATE_LIMIT = "off"
# Milestone 36: SIP instalments and GTT expiry run on demand in this test.
$env:FINSHIELD_INVESTOR_SCHEDULER = "off"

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

# Windows PowerShell 5.1 runs on .NET Framework, whose HTTP client sends
# "Expect: 100-continue" on POSTs and keeps connections open in a way that
# can pair a request with the wrong response. Send every request on its own
# connection without that header, as PowerShell 7 effectively does.
[System.Net.ServicePointManager]::Expect100Continue = $false
$client.DefaultRequestHeaders.ExpectContinue = $false
$client.DefaultRequestHeaders.ConnectionClose = $true

# The last response body, shown when an assertion fails.
$script:lastResponseText = ""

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

    # Now and then the embedded web server resets a connection before it
    # reads the request ("An error occurred while sending the request").
    # Such a request never reached the API, so it is sent once more.
    for ($attempt = 1; ; $attempt++) {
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

            # Milestone 32: the app's device ID, when a test sets one.
            if (-not [string]::IsNullOrWhiteSpace($script:deviceId)) {
                $request.Headers.TryAddWithoutValidation("X-Device-Id", $script:deviceId) | Out-Null
            }

            if (-not [string]::IsNullOrWhiteSpace($script:authToken)) {
                $request.Headers.Authorization =
                    [System.Net.Http.Headers.AuthenticationHeaderValue]::new(
                        "Bearer",
                        $script:authToken
                    )
            }

            try {
                $response = $client.SendAsync($request).GetAwaiter().GetResult()
            }
            catch {
                $inner = $_.Exception.InnerException
                if ($attempt -lt 2 -and $inner -is [System.Net.Http.HttpRequestException] -and
                    "$($inner.InnerException)" -match "reset by peer|forcibly closed|closed the connection") {
                    Write-Host "Connection reset by the server; sending $Method $Path again."
                    continue
                }
                throw
            }

            try {
                $statusCode = [int]$response.StatusCode
                $content = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $script:lastResponseText = "$Method $Path -> HTTP $statusCode $content"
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
}

function Assert-Equal {
    param($Actual, $Expected, [string]$Description)

    if ($Actual -ne $Expected) {
        throw "$Description - Expected '$Expected', got '$Actual'. Last response: $script:lastResponseText"
    }

    Write-Host "[PASS] $Description"
}

function Assert-True {
    param([bool]$Condition, [string]$Description)

    if (-not $Condition) {
        throw "Failed: $Description. Last response: $script:lastResponseText"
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
    # A count-min sketch never underestimates, but as the test database
    # grows, hash collisions can add a little on top of the true count of 2.
    $estimate = [long]$result.Data.estimatedTransactionCount
    Assert-True ($estimate -ge 2 -and $estimate -le 12) "Recipient frequency (count-min estimate >= 2)"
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


    # ------------------------------------------------------------
    # Milestone 31: UPI payment processing
    # ------------------------------------------------------------
    function New-TestCustomer {
        param([string]$Tag)
        $email = "pay-$Tag.$customerTag@example.com"
        $password = "FinShield-Payment-Test#2026"
        $reg = Invoke-ApiRequest POST "/api/auth/register" @{
            username = "pay_${Tag}_$customerTag"
            email    = $email
            password = $password
        }
        Assert-Equal $reg.StatusCode 201 "Payment test user '$Tag' registered"
        $script:authToken = $null
        $login = Invoke-ApiRequest POST "/api/auth/login" @{
            email    = $email
            password = $password
        }
        Assert-Equal $login.StatusCode 200 "Payment test user '$Tag' login"
        return [string]$login.Data.sessionToken
    }

    $payerToken = New-TestCustomer "payer"
    $payeeToken = New-TestCustomer "payee"
    $payerUpi = "payer$customerTag@finbank"
    $payeeUpi = "payee$customerTag@finbank"

    $script:authToken = $null
    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "100"
        idempotencyKey = "unauth-$runId"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 401 "Unauthenticated payment rejected"

    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/accounts/me"
    Assert-Equal $result.StatusCode 404 "No account before creation"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "100"
        idempotencyKey = "noaccount-$runId"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 403 "Payment without an account rejected"

    $result = Invoke-ApiRequest POST "/api/accounts" @{
        upiId    = $payerUpi.ToUpper()
        fullName = "Payer Test"
    }
    Assert-Equal $result.StatusCode 201 "Payer creates payment account"
    Assert-Equal $result.Data.account.upiId $payerUpi "UPI ID stored in lower case"
    Assert-Equal $result.Data.account.balancePaise "1000000" "Opening balance is Rs 10,000"

    $result = Invoke-ApiRequest POST "/api/accounts" @{
        upiId    = "second$customerTag@finbank"
        fullName = "Payer Test"
    }
    Assert-Equal $result.StatusCode 409 "Second account for the same user rejected"

    $script:authToken = $payeeToken
    $result = Invoke-ApiRequest POST "/api/accounts" @{
        upiId    = $payerUpi
        fullName = "Payee Test"
    }
    Assert-Equal $result.StatusCode 409 "Duplicate UPI ID rejected"

    $result = Invoke-ApiRequest POST "/api/accounts" @{
        upiId    = "bad id"
        fullName = "Payee Test"
    }
    Assert-Equal $result.StatusCode 422 "Invalid UPI ID rejected"

    $result = Invoke-ApiRequest POST "/api/accounts" @{
        upiId    = $payeeUpi
        fullName = "Payee Test"
    }
    Assert-Equal $result.StatusCode 201 "Payee creates payment account"

    # UPI PIN: required for every payment, 4 or 6 digits, not trivial.
    $payerPin = "482916"
    $script:authToken = $payerToken

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "100"
        idempotencyKey = "pay-$runId-nopin"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 403 "Payment before setting a PIN rejected"
    Assert-Equal $result.Data.code "PIN_NOT_SET" "PIN_NOT_SET code returned"

    $result = Invoke-ApiRequest POST "/api/accounts/me/pin" @{ newPin = "123456" }
    Assert-Equal $result.Data.code "PIN_WEAK" "Sequential PIN rejected"

    $result = Invoke-ApiRequest POST "/api/accounts/me/pin" @{ newPin = "11111" }
    Assert-Equal $result.Data.code "PIN_FORMAT" "Five-digit PIN rejected"

    $result = Invoke-ApiRequest POST "/api/accounts/me/pin" @{ newPin = $payerPin }
    Assert-Equal $result.StatusCode 200 "Payer sets UPI PIN"

    $result = Invoke-ApiRequest POST "/api/accounts/me/pin" @{ newPin = "305172" }
    Assert-Equal $result.StatusCode 400 "Changing a PIN requires the current PIN"

    $result = Invoke-ApiRequest GET "/api/accounts/me"
    Assert-True ([bool]$result.Data.pinSet) "Account reports PIN is set"
    Assert-True ([bool]$result.Data.limits.newAccount) "Account reports new-account limits"
    Assert-Equal $result.Data.limits.dailyAmountLimitPaise "500000" "New account limit is Rs 5,000"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "100"
        idempotencyKey = "pay-$runId-wrongpin"
        upiPin         = "905172"
    }
    Assert-Equal $result.StatusCode 403 "Wrong PIN rejected"
    Assert-Equal $result.Data.code "PIN_INCORRECT" "PIN_INCORRECT code returned"
    Assert-Equal $result.Data.attemptsRemaining 2 "Two PIN attempts remain"

    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/accounts/lookup?upiId=$payeeUpi"
    Assert-Equal $result.StatusCode 200 "Payee lookup"
    Assert-Equal $result.Data.fullName "Payee Test" "Lookup shows the registered name"

    $result = Invoke-ApiRequest GET "/api/accounts/lookup?upiId=nobody$customerTag@finbank"
    Assert-Equal $result.StatusCode 404 "Unknown UPI ID lookup returns 404"

    $paymentKey = "pay-$runId-first"
    $firstPayment = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "25000"
        idempotencyKey = $paymentKey
        upiPin         = $payerPin
    }
    Assert-Equal $firstPayment.StatusCode 201 "Payment completed"
    Assert-Equal $firstPayment.Data.result "completed" "Payment result is completed"
    Assert-Equal $firstPayment.Data.transactionStatus "success" "Payment status is success"
    Assert-Equal $firstPayment.Data.balancePaise "975000" "Payer balance after payment"
    Assert-True (-not [string]::IsNullOrWhiteSpace([string]$firstPayment.Data.transactionId)) "Server generated a transaction ID"
    # A completed payment is a successful transaction for analytics too.
    $expectedTotal = [string]([long]$expectedTotal + 1)

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "25000"
        idempotencyKey = $paymentKey
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 200 "Retried payment returns 200"
    Assert-Equal $result.Data.result "duplicate" "Retried payment is not charged again"
    Assert-Equal $result.Data.transactionId $firstPayment.Data.transactionId "Retry returns the original transaction ID"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "5000000"
        idempotencyKey = "pay-$runId-toomuch"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 422 "Insufficient balance rejected"
    Assert-Equal $result.Data.code "INSUFFICIENT_FUNDS" "INSUFFICIENT_FUNDS code returned"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "10000001"
        idempotencyKey = "pay-$runId-limit"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 422 "UPI per-transaction limit enforced"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payerUpi
        amountPaise    = "100"
        idempotencyKey = "pay-$runId-self"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 422 "Payment to own UPI ID rejected"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        transactionId  = "12345"
        receiverUpiId  = $payeeUpi
        amountPaise    = "100"
        idempotencyKey = "pay-$runId-clientid"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 400 "Client-chosen transaction ID rejected"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = "nobody$customerTag@finbank"
        amountPaise    = "100"
        idempotencyKey = "pay-$runId-unknown"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 404 "Payment to unknown UPI ID rejected"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "100"
        idempotencyKey = "short"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 422 "Short idempotency key rejected"

    $script:authToken = $payeeToken
    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payerUpi
        amountPaise    = "100"
        idempotencyKey = $paymentKey
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 409 "Another account cannot reuse an idempotency key"

    $result = Invoke-ApiRequest GET "/api/accounts/me"
    Assert-Equal $result.Data.account.balancePaise "1025000" "Payee balance after payment"

    $result = Invoke-ApiRequest GET "/api/accounts/me/transactions?limit=5"
    Assert-Equal $result.StatusCode 200 "Payee transaction history"
    $received = @($result.Data.transactions | Where-Object { $_.transactionId -eq $firstPayment.Data.transactionId })
    Assert-Equal $received.Count 1 "Payment appears in payee history"
    Assert-Equal $received[0].direction "received" "History shows the payment as received"
    Assert-Equal $received[0].counterpartyUpiId $payerUpi "History shows the payer's UPI ID"

    # A payment to a blacklisted account is held and moves no money.
    $script:authToken = $payerToken
    $result = Invoke-ApiRequest POST "/api/admin/accounts" @{
        upiId    = "mule$customerTag@finbank"
        fullName = "Mule Account"
    }
    Assert-Equal $result.StatusCode 403 "Customer cannot create accounts for others"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/accounts" @{
        upiId    = "mule$customerTag@finbank"
        fullName = "Mule Account"
    }
    Assert-Equal $result.StatusCode 201 "Administrator creates a payment account"
    $muleAccount = [string]$result.Data.account.accountId

    $result = Invoke-ApiRequest POST "/api/admin/blacklist" @{
        accountId = $muleAccount
        reason    = "Payment test mule"
    }
    Assert-Equal $result.StatusCode 201 "Mule account blacklisted"

    $script:authToken = $payerToken
    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = "mule$customerTag@finbank"
        amountPaise    = "10000"
        idempotencyKey = "pay-$runId-mule"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 202 "Payment to blacklisted account held"
    Assert-Equal $result.Data.transactionStatus "pending" "Held payment is pending"
    Assert-Equal $result.Data.balancePaise "975000" "Held payment moves no money"

    # A new account may send only Rs 5,000 in its first 24 hours
    # (Rs 250 sent + Rs 100 held so far).
    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "480000"
        idempotencyKey = "pay-$runId-newlimit"
        upiPin         = $payerPin
    }
    Assert-Equal $result.StatusCode 422 "New-account limit enforced"
    Assert-Equal $result.Data.code "NEW_ACCOUNT_LIMIT" "NEW_ACCOUNT_LIMIT code returned"

    $result = Invoke-ApiRequest GET "/api/accounts/me"
    Assert-Equal $result.Data.limits.usedLast24HoursPaise "35000" "Usage counts completed and held payments"
    Assert-Equal $result.Data.limits.countLast24Hours 2 "Usage counts two payments"

    # Three wrong PINs lock the PIN for 24 hours (tested on the payee).
    $script:authToken = $payeeToken
    $result = Invoke-ApiRequest POST "/api/accounts/me/pin" @{ newPin = "740219" }
    Assert-Equal $result.StatusCode 200 "Payee sets UPI PIN"

    foreach ($attempt in 1..2) {
        $result = Invoke-ApiRequest POST "/api/payments" @{
            receiverUpiId  = $payerUpi
            amountPaise    = "100"
            idempotencyKey = "lock-$runId-$attempt"
            upiPin         = "111222"
        }
        Assert-Equal $result.StatusCode 403 "Wrong PIN attempt $attempt"
    }

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payerUpi
        amountPaise    = "100"
        idempotencyKey = "lock-$runId-3"
        upiPin         = "111222"
    }
    Assert-Equal $result.StatusCode 423 "Third wrong PIN locks the PIN"
    Assert-Equal $result.Data.code "PIN_LOCKED" "PIN_LOCKED code returned"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payerUpi
        amountPaise    = "100"
        idempotencyKey = "lock-$runId-4"
        upiPin         = "740219"
    }
    Assert-Equal $result.StatusCode 423 "Correct PIN refused while locked"

    $result = Invoke-ApiRequest GET "/api/accounts/me"
    Assert-True ([bool]$result.Data.pinLocked) "Account reports the PIN lock"


    # ------------------------------------------------------------
    # Milestone 32: fraud rings, shared devices, lookalike payees
    # and the scam message checker
    # ------------------------------------------------------------
    $ringPin = "395184"
    $ringIds = @{}
    $ringTokens = @{}
    $ringUpis = @{
        one   = "ringshopm$customerTag@finbank"
        two   = "ringtwo$customerTag@finbank"
        # Imitates ring one: "rn" reads as "m".
        three = "ringshoprn$customerTag@finbank"
    }

    foreach ($name in @("one", "two", "three")) {
        $ringTokens[$name] = New-TestCustomer "ring$name"
        $script:authToken = $ringTokens[$name]
        $script:deviceId = "dev-$name-$runId"
        $result = Invoke-ApiRequest POST "/api/accounts" @{
            upiId    = $ringUpis[$name]
            fullName = "Ring $name"
        }
        Assert-Equal $result.StatusCode 201 "Ring account '$name' created"
        $ringIds[$name] = [string]$result.Data.account.accountId

        $result = Invoke-ApiRequest POST "/api/accounts/me/pin" @{ newPin = $ringPin }
        Assert-Equal $result.StatusCode 200 "Ring account '$name' sets UPI PIN"
    }

    $script:deviceId = "bad id!"
    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $ringUpis.two
        amountPaise    = "100"
        idempotencyKey = "baddevice-$runId"
        upiPin         = $ringPin
    }
    Assert-Equal $result.StatusCode 400 "Malformed X-Device-Id rejected"

    # Verified merchants.
    $result = Invoke-ApiRequest POST "/api/admin/accounts/$($ringIds.one)/verify-merchant"
    Assert-Equal $result.StatusCode 403 "Customer cannot verify merchants"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/accounts/$($ringIds.one)/verify-merchant"
    Assert-Equal $result.StatusCode 201 "Administrator verifies a merchant"
    Assert-Equal $result.Data.upiId $ringUpis.one "Verified merchant UPI ID"

    $result = Invoke-ApiRequest POST "/api/admin/accounts/$($ringIds.one)/verify-merchant"
    Assert-Equal $result.StatusCode 200 "Verifying twice is harmless"

    $result = Invoke-ApiRequest POST "/api/admin/accounts/987654321098765/verify-merchant"
    Assert-Equal $result.StatusCode 404 "Unknown account cannot be verified"

    $script:authToken = $ringTokens.two
    $result = Invoke-ApiRequest GET "/api/accounts/lookup?upiId=$($ringUpis.three)"
    Assert-Equal $result.StatusCode 200 "Lookalike payee lookup"
    Assert-Equal $result.Data.lookalikeOf $ringUpis.one "Lookup warns the payee imitates a verified merchant"
    Assert-True (-not [bool]$result.Data.verifiedMerchant) "Lookalike payee is not verified"

    $result = Invoke-ApiRequest GET "/api/accounts/lookup?upiId=$($ringUpis.one)"
    Assert-True ([bool]$result.Data.verifiedMerchant) "Verified merchant shown as verified"
    Assert-True ($null -eq $result.Data.lookalikeOf) "Verified merchant is not a lookalike"

    # one -> two -> three -> one: a fraud ring.
    function Send-RingPayment {
        param([string]$From, [string]$To, [string]$Key, [string]$Amount = "10000")
        $script:authToken = $ringTokens[$From]
        return Invoke-ApiRequest POST "/api/payments" @{
            receiverUpiId  = $ringUpis[$To]
            amountPaise    = $Amount
            idempotencyKey = "ring-$runId-$Key"
            upiPin         = $ringPin
        }
    }

    $script:deviceId = "dev-one-$runId"
    $result = Send-RingPayment "one" "two" "a"
    $ringTxnA = [string]$result.Data.transactionId
    Assert-Equal $result.StatusCode 201 "Ring payment one -> two completes"
    Assert-Equal @($result.Data.triggeredRules).Count 0 "First ring payment raises no rules"

    $script:deviceId = "dev-two-$runId"
    $result = Send-RingPayment "two" "three" "b"
    Assert-Equal $result.StatusCode 201 "Payment to lookalike payee completes (monitored)"
    $hits = @($result.Data.triggeredRules | Where-Object { $_.rule -eq "Lookalike Payee" })
    Assert-Equal $hits.Count 1 "Lookalike Payee rule returned"

    $script:deviceId = "dev-three-$runId"
    $result = Send-RingPayment "three" "one" "c"
    Assert-Equal $result.StatusCode 201 "Ring-closing payment completes (monitored)"
    $hits = @($result.Data.triggeredRules | Where-Object { $_.rule -eq "Fraud Ring" })
    Assert-Equal $hits.Count 1 "Fraud Ring rule returned"

    $script:authToken = $ringTokens.one
    $result = Invoke-ApiRequest GET "/api/admin/fraud/rings"
    Assert-Equal $result.StatusCode 403 "Customer cannot list fraud rings"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/fraud/rings"
    Assert-Equal $result.StatusCode 200 "Administrator lists fraud rings"
    $ourRing = @($result.Data.rings | Where-Object { $_.accountIds -contains $ringIds.one })
    Assert-Equal $ourRing.Count 1 "Ring found by Tarjan SCC"
    Assert-Equal ([int]$ourRing[0].size) 3 "Ring has three accounts"

    # Three accounts on one phone: the third payment is held.
    # (New amounts, so the Repeated Payment rule does not fire.)
    $script:deviceId = "farm-$runId"
    $result = Send-RingPayment "one" "two" "d" "12000"
    Assert-Equal $result.StatusCode 201 "First account on shared device pays"
    $result = Send-RingPayment "two" "three" "e" "13000"
    $heldTxnE = [string]$result.Data.transactionId
    Assert-Equal $result.StatusCode 202 "Ring member paying a lookalike payee is held"
    $hits = @($result.Data.triggeredRules | Where-Object { $_.rule -eq "Shared Device" })
    Assert-Equal $hits.Count 0 "Two accounts on one device is not flagged"
    $result = Send-RingPayment "three" "one" "f" "14000"
    $heldTxnF = [string]$result.Data.transactionId
    Assert-Equal $result.StatusCode 202 "Third account on shared device in a ring is held"
    $hits = @($result.Data.triggeredRules | Where-Object { $_.rule -eq "Shared Device" })
    Assert-Equal $hits.Count 1 "Shared Device rule returned"

    # Completed ring payments: a, b, c and d.
    $expectedTotal = [string]([long]$expectedTotal + 4)

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/fraud/accounts/$($ringIds.one)/network"
    Assert-Equal $result.StatusCode 200 "Administrator views account network"
    Assert-True ([bool]$result.Data.inFraudRing) "Network report: in a fraud ring"
    Assert-Equal @($result.Data.deviceCluster).Count 3 "Network report: device cluster of three"

    $result = Invoke-ApiRequest GET "/api/admin/fraud/accounts/abc/network"
    Assert-Equal $result.StatusCode 400 "Invalid account ID rejected"

    # Scam message checker.
    $script:deviceId = $null
    $script:authToken = $null
    $result = Invoke-ApiRequest POST "/api/scam/check-message" @{ message = "hello" }
    Assert-Equal $result.StatusCode 401 "Unauthenticated scam check rejected"

    $script:authToken = $ringTokens.two
    $scamText = "Dear customer, your account will be blocked. KYC expired. Update immediately at http://sbi-kyc-update.xyz/login"
    $result = Invoke-ApiRequest POST "/api/scam/check-message" @{ message = $scamText }
    Assert-Equal $result.StatusCode 200 "Scam check HTTP status"
    Assert-Equal $result.Data.verdict "likely_scam" "KYC scam detected"
    Assert-True (@($result.Data.phrases).Count -ge 3) "Scam phrases returned"
    $firstPhrase = @($result.Data.phrases)[0]
    Assert-Equal $scamText.Substring([int]$firstPhrase.start, [int]$firstPhrase.length).ToLower() `
        $firstPhrase.phrase "Phrase offsets point into the message"
    Assert-True ([int]@($result.Data.links)[0].riskPoints -ge 35) "Fake bank link flagged"

    $result = Invoke-ApiRequest POST "/api/scam/check-message" @{
        message = "Your OTP is 482913. Do not share it with anyone."
    }
    Assert-Equal $result.Data.verdict "safe" "Genuine OTP message is safe"

    $result = Invoke-ApiRequest POST "/api/scam/check-message" @{
        message = "Pay the refund fee to $($ringUpis.three)"
    }
    Assert-Equal @($result.Data.upiIds)[0].lookalikeOf $ringUpis.one "UPI ID in a message checked for lookalikes"

    $result = Invoke-ApiRequest POST "/api/scam/check-message" @{ message = "" }
    Assert-Equal $result.StatusCode 400 "Empty message rejected"


    # ------------------------------------------------------------
    # Milestone 33: fraud monitoring - review queue, decisions,
    # customer cancellation, account freeze and audit log
    # ------------------------------------------------------------
    $script:deviceId = $null
    $script:authToken = $ringTokens.one
    $result = Invoke-ApiRequest GET "/api/admin/fraud/dashboard"
    Assert-Equal $result.StatusCode 403 "Customer cannot open the fraud dashboard"
    $result = Invoke-ApiRequest GET "/api/admin/reviews"
    Assert-Equal $result.StatusCode 403 "Customer cannot see the review queue"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/fraud/dashboard"
    Assert-Equal $result.StatusCode 200 "Administrator opens the fraud dashboard"
    Assert-True ([int]$result.Data.pendingReviews -ge 2) "Dashboard counts held payments"
    Assert-Equal @($result.Data.hourly).Count 24 "Dashboard has 24 hourly buckets"

    $result = Invoke-ApiRequest GET "/api/admin/reviews?limit=200"
    Assert-Equal $result.StatusCode 200 "Administrator loads the review queue"
    $queued = @($result.Data.payments | Where-Object { $_.transactionId -eq $heldTxnF })
    Assert-Equal $queued.Count 1 "Held payment is in the review queue"
    Assert-True (@($queued[0].rules).Count -ge 2) "Queue shows the rules that held the payment"
    Assert-Equal $queued[0].senderUpiId $ringUpis.three "Queue shows the sender"

    $result = Invoke-ApiRequest POST "/api/admin/reviews/$heldTxnF/approve" @{ note = "Customer confirmed by phone" }
    Assert-Equal $result.StatusCode 200 "Administrator approves a held payment"
    Assert-Equal $result.Data.transactionStatus "success" "Approved payment completes"
    $expectedTotal = [string]([long]$expectedTotal + 1)

    $result = Invoke-ApiRequest POST "/api/admin/reviews/$heldTxnF/approve"
    Assert-Equal $result.StatusCode 409 "A decided payment cannot be decided again"

    $result = Invoke-ApiRequest POST "/api/admin/reviews/$heldTxnE/reject"
    Assert-Equal $result.StatusCode 400 "Rejection needs a note"
    $result = Invoke-ApiRequest POST "/api/admin/reviews/$heldTxnE/reject" @{ note = "Lookalike payee in a fraud ring" }
    Assert-Equal $result.StatusCode 200 "Administrator rejects a held payment"
    Assert-Equal $result.Data.transactionStatus "failed" "Rejected payment fails"

    $result = Invoke-ApiRequest POST "/api/admin/reviews/$heldTxnE/hold"
    Assert-Equal $result.StatusCode 404 "Unknown review action rejected"

    # The sender cancels a payment that is waiting for review.
    $script:deviceId = "farm-$runId"
    $result = Send-RingPayment "one" "two" "g" "15000"
    Assert-Equal $result.StatusCode 202 "Shared-device ring payment held"
    $heldTxnG = [string]$result.Data.transactionId

    $script:authToken = $ringTokens.two
    $result = Invoke-ApiRequest POST "/api/payments/$heldTxnG/cancel"
    Assert-Equal $result.StatusCode 403 "Only the sender can cancel a held payment"

    $script:authToken = $ringTokens.one
    $result = Invoke-ApiRequest POST "/api/payments/$heldTxnG/cancel"
    Assert-Equal $result.StatusCode 200 "Sender cancels a held payment"
    $result = Invoke-ApiRequest POST "/api/payments/$heldTxnG/cancel"
    Assert-Equal $result.StatusCode 409 "Cancelled payment cannot be cancelled again"

    $result = Invoke-ApiRequest GET "/api/accounts/me/transactions?limit=20"
    $cancelled = @($result.Data.transactions | Where-Object { $_.transactionId -eq $heldTxnG })
    Assert-Equal $cancelled[0].reviewDecision "cancelled" "History shows the cancellation"

    # Freeze stops an account sending and receiving.
    $script:deviceId = "dev-one-$runId"
    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/accounts/$($ringIds.two)/freeze"
    Assert-Equal $result.StatusCode 400 "Freeze needs a reason"
    $result = Invoke-ApiRequest POST "/api/admin/accounts/$($ringIds.two)/freeze" @{ reason = "Suspected mule account" }
    Assert-Equal $result.StatusCode 200 "Administrator freezes an account"
    $result = Invoke-ApiRequest POST "/api/admin/accounts/$($ringIds.two)/freeze" @{ reason = "Again" }
    Assert-Equal $result.StatusCode 409 "Freezing twice is refused"

    $result = Send-RingPayment "one" "two" "h" "16000"
    Assert-Equal $result.StatusCode 423 "Payment to a frozen account refused"
    Assert-Equal $result.Data.code "PAYEE_FROZEN" "PAYEE_FROZEN code returned"

    $script:deviceId = "dev-two-$runId"
    $result = Send-RingPayment "two" "one" "i" "17000"
    Assert-Equal $result.StatusCode 423 "Frozen account cannot send"
    Assert-Equal $result.Data.code "ACCOUNT_FROZEN" "ACCOUNT_FROZEN code returned"

    $result = Invoke-ApiRequest GET "/api/accounts/me"
    Assert-True ([bool]$result.Data.frozen) "Account reports it is frozen"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/accounts/$($ringIds.two)/unfreeze" @{ reason = "Cleared after review" }
    Assert-Equal $result.StatusCode 200 "Administrator unfreezes the account"
    $result = Invoke-ApiRequest POST "/api/admin/accounts/987654321098765/freeze" @{ reason = "x" }
    Assert-Equal $result.StatusCode 404 "Unknown account cannot be frozen"

    # verify-merchant still routes correctly next to /accounts/{id}/{action}.
    $result = Invoke-ApiRequest POST "/api/admin/accounts/$($ringIds.one)/verify-merchant"
    Assert-Equal $result.StatusCode 200 "Verify-merchant route still works"

    $script:deviceId = $null


    # ------------------------------------------------------------
    # Milestone 34: stock exchange
    # ------------------------------------------------------------
    # An earlier, interrupted run may have left SBIN under surveillance
    # (Milestone 35) or its alerts open: start from a normal market.
    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/asm" @{ symbol = "SBIN"; stage = "none" }
    Assert-Equal $result.StatusCode 200 "SBIN starts without surveillance measures"
    # Close SBIN alerts an earlier, interrupted run may have left open, so
    # they do not count towards ASM here.
    $result = Invoke-ApiRequest GET "/api/admin/surveillance/alerts?status=active&limit=500"
    foreach ($alert in @($result.Data.alerts | Where-Object { $_.symbol -eq "SBIN" })) {
        Invoke-ApiRequest POST "/api/admin/surveillance/alerts/$($alert.alertId)/close" @{ note = "Earlier test run" } | Out-Null
    }
    Invoke-ApiRequest POST "/api/admin/surveillance/resume" @{ reason = "Earlier test run" } | Out-Null
    Invoke-ApiRequest POST "/api/admin/surveillance/resume" @{ symbol = "ITC"; reason = "Earlier test run" } | Out-Null
    Invoke-ApiRequest POST "/api/admin/surveillance/trading-window" @{ symbol = "INFY"; closed = $false } | Out-Null

    $script:authToken = $null
    $result = Invoke-ApiRequest GET "/api/market/instruments"
    Assert-Equal $result.StatusCode 401 "Market data needs a session"

    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/market/status"
    Assert-Equal $result.StatusCode 200 "Market status"
    Assert-True ([bool]$result.Data.open) "Simulated market is open"

    $result = Invoke-ApiRequest GET "/api/market/instruments"
    Assert-True (@($result.Data.instruments).Count -ge 8) "Instruments listed"
    $sbin = @($result.Data.instruments | Where-Object { $_.symbol -eq "SBIN" })[0]
    Assert-True ($null -ne $sbin) "SBIN is listed"
    $bandLower = [long]$sbin.bandLowerPaise

    $result = Invoke-ApiRequest GET "/api/market/instruments/SBIN"
    Assert-Equal $result.StatusCode 200 "Instrument detail"
    Assert-True (@($result.Data.asks).Count -ge 1) "Market maker quotes asks"
    $result = Invoke-ApiRequest GET "/api/market/instruments/NOPE"
    Assert-Equal $result.StatusCode 404 "Unknown instrument"

    $result = Invoke-ApiRequest POST "/api/trading/funds" @{ direction = "add"; amountPaise = "200000" }
    Assert-Equal $result.StatusCode 400 "Adding funds needs the UPI PIN"
    $result = Invoke-ApiRequest POST "/api/trading/funds" @{ direction = "add"; amountPaise = "500000"; upiPin = $payerPin }
    Assert-Equal $result.StatusCode 200 "Funds added from the UPI account"
    $result = Invoke-ApiRequest GET "/api/trading/account"
    Assert-Equal $result.Data.availablePaise "500000" "Trading balance credited"

    $orderKey = "order-$runId"
    $marketBuy = @{
        symbol = "SBIN"; side = "buy"; orderType = "market"; quantity = "2"; clientOrderId = $orderKey
    }
    $result = Invoke-ApiRequest POST "/api/trading/orders" $marketBuy
    Assert-Equal $result.StatusCode 201 "Market buy accepted"
    Assert-Equal $result.Data.order.status "filled" "Market buy filled by the market maker"
    $marketOrderId = [string]$result.Data.order.orderId
    $result = Invoke-ApiRequest POST "/api/trading/orders" $marketBuy
    Assert-Equal $result.StatusCode 200 "Repeated clientOrderId returns the same order"
    Assert-Equal ([string]$result.Data.order.orderId) $marketOrderId "Duplicate returns the original order"

    $result = Invoke-ApiRequest GET "/api/trading/holdings"
    $sbinHolding = @($result.Data.holdings | Where-Object { $_.symbol -eq "SBIN" })
    Assert-Equal $sbinHolding[0].quantity "2" "Shares in holdings"

    $result = Invoke-ApiRequest GET "/api/trading/trades"
    Assert-True (@($result.Data.trades).Count -ge 1) "Trades listed"
    Assert-True ([long]@($result.Data.trades)[0].charges.sttPaise -gt 0) "STT charged on the trade"
    Assert-True (@($result.Data.trades)[0].settlementDate -match '^\d{4}-\d{2}-\d{2}$') "T+1 settlement date"

    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "sell"; orderType = "limit"; quantity = "5"; limitPricePaise = "85000" }
    Assert-Equal $result.StatusCode 422 "Cannot sell more shares than held"
    Assert-Equal $result.Data.code "INSUFFICIENT_HOLDINGS" "INSUFFICIENT_HOLDINGS code"
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "buy"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]($bandLower + 3) }
    Assert-Equal $result.Data.code "INVALID_TICK" "Tick size enforced"
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "buy"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]($bandLower - 500) }
    Assert-Equal $result.Data.code "PRICE_OUT_OF_BAND" "Price band enforced"
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "buy"; orderType = "limit"; quantity = "1" }
    Assert-Equal $result.Data.code "INVALID_PRICE" "Limit order needs a price"
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "hold"; orderType = "limit"; quantity = "1"; limitPricePaise = "85000" }
    Assert-Equal $result.StatusCode 400 "Invalid side rejected"

    # A bid at the bottom of the band rests in the book.
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{
        symbol = "SBIN"; side = "buy"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]$bandLower
    }
    Assert-Equal $result.StatusCode 201 "Limit buy accepted"
    Assert-Equal $result.Data.order.status "open" "Limit buy rests in the book"
    $restingOrderId = [string]$result.Data.order.orderId
    $result = Invoke-ApiRequest GET "/api/trading/account"
    Assert-True ([long]$result.Data.blockedPaise -gt $bandLower) "Funds blocked for the open order"

    $result = Invoke-ApiRequest GET "/api/trading/orders?status=open"
    Assert-True (@($result.Data.orders | Where-Object { $_.orderId -eq $restingOrderId }).Count -eq 1) "Open orders list"

    # Indices, movers, watchlist, alerts and order modification.
    $result = Invoke-ApiRequest GET "/api/market/indices"
    Assert-Equal @($result.Data.indices)[0].name "FINSHIELD" "Market index"
    Assert-True (@($result.Data.indices).Count -ge 5) "Sector indices"
    $result = Invoke-ApiRequest GET "/api/market/movers"
    Assert-Equal $result.StatusCode 200 "Top gainers, losers and most active"
    Assert-True (@($result.Data.mostActive).Count -ge 1) "Traded stocks are among the most active"

    $result = Invoke-ApiRequest POST "/api/trading/watchlist" @{ symbol = "SBIN" }
    Assert-Equal $result.StatusCode 201 "Added to watchlist"
    $result = Invoke-ApiRequest POST "/api/trading/watchlist" @{ symbol = "SBIN" }
    Assert-Equal $result.StatusCode 200 "Adding twice is harmless"
    $result = Invoke-ApiRequest POST "/api/trading/watchlist" @{ symbol = "NOPE" }
    Assert-Equal $result.StatusCode 404 "Unknown stock cannot be watched"
    $result = Invoke-ApiRequest GET "/api/trading/watchlist"
    Assert-Equal @($result.Data.watchlist)[0].symbol "SBIN" "Watchlist lists the stock"
    $result = Invoke-ApiRequest POST "/api/trading/watchlist/SBIN/remove"
    Assert-Equal $result.StatusCode 200 "Removed from watchlist"
    $result = Invoke-ApiRequest POST "/api/trading/watchlist/SBIN/remove"
    Assert-Equal $result.StatusCode 404 "Removing twice reports not found"

    $result = Invoke-ApiRequest GET "/api/market/instruments/SBIN"
    $sbinLast = [long]$(if ($result.Data.lastPricePaise) { $result.Data.lastPricePaise } else { $result.Data.previousClosePaise })
    $result = Invoke-ApiRequest POST "/api/trading/alerts" @{ symbol = "SBIN"; direction = "above"; pricePaise = [string]($sbinLast - 5) }
    Assert-Equal $result.Data.code "ALREADY_CROSSED" "Alert must be beyond the current price"
    $result = Invoke-ApiRequest POST "/api/trading/alerts" @{ symbol = "SBIN"; direction = "below"; pricePaise = [string]($sbinLast - 500) }
    Assert-Equal $result.StatusCode 201 "Price alert set"
    $alertId = [string]$result.Data.alertId
    $result = Invoke-ApiRequest GET "/api/trading/alerts"
    Assert-Equal @($result.Data.alerts | Where-Object { $_.alertId -eq $alertId })[0].status "active" "Alert listed as active"
    $result = Invoke-ApiRequest POST "/api/trading/alerts/$alertId/cancel"
    Assert-Equal $result.StatusCode 200 "Alert cancelled"
    $result = Invoke-ApiRequest POST "/api/trading/alerts/$alertId/cancel"
    Assert-Equal $result.StatusCode 404 "Cancelled alert cannot be cancelled again"

    $result = Invoke-ApiRequest POST "/api/trading/orders/$restingOrderId/modify" @{ quantity = "2" }
    Assert-Equal $result.StatusCode 200 "Order quantity raised"
    Assert-Equal $result.Data.order.quantity "2" "New quantity saved"
    $result = Invoke-ApiRequest POST "/api/trading/orders/$restingOrderId/modify" @{ limitPricePaise = [string]($bandLower + 5) }
    Assert-Equal $result.Data.order.limitPricePaise ([string]($bandLower + 5)) "Order price changed"
    $result = Invoke-ApiRequest POST "/api/trading/orders/$restingOrderId/modify" @{ quantity = "2" }
    Assert-Equal $result.Data.code "NO_CHANGE" "Modify with no change rejected"
    $result = Invoke-ApiRequest POST "/api/trading/orders/$restingOrderId/modify" @{}
    Assert-Equal $result.StatusCode 400 "Modify needs something to change"
    $script:authToken = $ringTokens.two
    $result = Invoke-ApiRequest POST "/api/trading/orders/$restingOrderId/modify" @{ quantity = "3" }
    Assert-Equal $result.StatusCode 404 "Another user cannot modify the order"
    $script:authToken = $payerToken

    # A second resting order to cancel.
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{
        symbol = "SBIN"; side = "buy"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]($bandLower + 5)
    }
    $cancelOrderId = [string]$result.Data.order.orderId
    $script:authToken = $ringTokens.two
    $result = Invoke-ApiRequest POST "/api/trading/orders/$cancelOrderId/cancel"
    Assert-Equal $result.StatusCode 404 "Another user cannot cancel the order"
    $script:authToken = $payerToken
    $result = Invoke-ApiRequest POST "/api/trading/orders/$cancelOrderId/cancel"
    Assert-Equal $result.StatusCode 200 "Owner cancels the order"
    $result = Invoke-ApiRequest POST "/api/trading/orders/$cancelOrderId/cancel"
    Assert-Equal $result.StatusCode 409 "Cancelled order cannot be cancelled again"

    $result = Invoke-ApiRequest GET "/api/market/instruments/SBIN/candles?count=30"
    Assert-True (@($result.Data.candles).Count -ge 1) "One-minute candles"
    $result = Invoke-ApiRequest GET "/api/market/instruments/SBIN/trades"
    Assert-True (@($result.Data.trades).Count -ge 1) "Time and sales"

    $result = Invoke-ApiRequest POST "/api/trading/funds" @{ direction = "withdraw"; amountPaise = "9999999"; upiPin = $payerPin }
    Assert-Equal $result.StatusCode 422 "Cannot withdraw more than free trading cash"
    $result = Invoke-ApiRequest POST "/api/trading/funds" @{ direction = "withdraw"; amountPaise = "10000"; upiPin = $payerPin }
    Assert-Equal $result.StatusCode 200 "Funds withdrawn to the UPI account"

    $result = Invoke-ApiRequest POST "/api/admin/exchange/end-of-day"
    Assert-Equal $result.StatusCode 403 "Customer cannot run end of day"

    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/admin/ledger/reconcile"
    Assert-Equal $result.StatusCode 403 "Customer cannot run ledger reconciliation"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/ledger/reconcile"
    Assert-Equal $result.StatusCode 200 "Administrator runs ledger reconciliation"
    Assert-True ([bool]$result.Data.balanced) "Ledger balances match account balances"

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
    $env:FINSHIELD_ORDER_RATE_LIMIT = "10"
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
    $estimate = [long]$recipientAfterRestart.Data.estimatedTransactionCount
    Assert-True ($estimate -ge 2 -and $estimate -le 12) "Recipient frequency after restart (count-min estimate >= 2)"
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


    # Payments survive a restart: balances, ledger and idempotency keys.
    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/accounts/me"
    # Rs 4,900 net moved to the trading account in Milestone 34.
    Assert-Equal $result.Data.account.balancePaise "485000" "Payer balance survives API restart"

    $result = Invoke-ApiRequest POST "/api/payments" @{
        receiverUpiId  = $payeeUpi
        amountPaise    = "25000"
        idempotencyKey = $paymentKey
        upiPin         = $payerPin
    }
    Assert-Equal $result.Data.result "duplicate" "Idempotency key still recognised after restart"


    # Milestone 32: devices, merchants and rings are rebuilt at startup.
    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/fraud/accounts/$($ringIds.one)/network"
    Assert-Equal @($result.Data.deviceCluster).Count 3 "Device links survive API restart"
    Assert-True ([bool]$result.Data.inFraudRing) "Fraud ring rebuilt after API restart"

    $script:authToken = $ringTokens.two
    $result = Invoke-ApiRequest GET "/api/accounts/lookup?upiId=$($ringUpis.three)"
    Assert-Equal $result.Data.lookalikeOf $ringUpis.one "Verified merchants survive API restart"



    # Milestone 34: the open order is rebuilt into the book after restart,
    # then end of day expires it.
    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/trading/orders?status=open"
    Assert-True (@($result.Data.orders | Where-Object { $_.orderId -eq $restingOrderId }).Count -eq 1) "Open order survives API restart"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/exchange/end-of-day"
    Assert-Equal $result.StatusCode 200 "Administrator runs end of day"
    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/trading/orders?status=all"
    $expiredOrder = @($result.Data.orders | Where-Object { $_.orderId -eq $restingOrderId })[0]
    Assert-Equal $expiredOrder.status "cancelled" "DAY order expired at end of day"
    $result = Invoke-ApiRequest GET "/api/trading/account"
    Assert-Equal $result.Data.blockedPaise "0" "End of day releases blocked funds"

    # Milestone 33: fraud complaint with lien and refund. Run after the
    # restart check because a full refund reverses a payment, which the
    # analytics drops when it is rebuilt.
    $script:authToken = $ringTokens.one
    $result = Invoke-ApiRequest GET "/api/accounts/me"
    $oneBalanceBefore = [long]$result.Data.account.balancePaise

    $result = Invoke-ApiRequest POST "/api/complaints" @{ transactionId = $ringTxnA }
    Assert-Equal $result.StatusCode 400 "Complaint needs a description"

    $script:authToken = $ringTokens.two
    $result = Invoke-ApiRequest POST "/api/complaints" @{ transactionId = $ringTxnA; description = "Not mine" }
    Assert-Equal $result.StatusCode 403 "Only the sender can report a payment"
    $result = Invoke-ApiRequest POST "/api/complaints" @{ transactionId = $heldTxnE; description = "Held one" }
    Assert-Equal $result.StatusCode 422 "A payment that never completed cannot be reported"

    $script:authToken = $ringTokens.one
    $result = Invoke-ApiRequest POST "/api/complaints" @{
        transactionId = $ringTxnA
        description   = "Caller said he was from the bank and asked me to pay"
    }
    Assert-Equal $result.StatusCode 201 "Customer reports a payment as fraud"
    $complaintId = [string]$result.Data.complaint.complaintId
    Assert-Equal $result.Data.complaint.lienPaise "10000" "Lien placed on the receiver"

    $result = Invoke-ApiRequest POST "/api/complaints" @{ transactionId = $ringTxnA; description = "Again" }
    Assert-Equal $result.StatusCode 409 "A payment can be reported only once"

    $script:authToken = $ringTokens.two
    $result = Invoke-ApiRequest GET "/api/accounts/me"
    Assert-Equal $result.Data.lienPaise "10000" "Receiver sees the lien"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/complaints"
    Assert-Equal $result.StatusCode 200 "Administrator lists open complaints"
    $listed = @($result.Data.complaints | Where-Object { $_.complaintId -eq $complaintId })
    Assert-Equal $listed.Count 1 "Complaint is in the open list"

    $result = Invoke-ApiRequest POST "/api/admin/complaints/$complaintId/refund"
    Assert-Equal $result.StatusCode 400 "Refund needs a note"
    $result = Invoke-ApiRequest POST "/api/admin/complaints/$complaintId/refund" @{ note = "Confirmed impersonation scam" }
    Assert-Equal $result.StatusCode 200 "Administrator refunds the complaint"
    Assert-Equal $result.Data.complaint.status "refunded" "Complaint marked refunded"
    $result = Invoke-ApiRequest POST "/api/admin/complaints/$complaintId/reject" @{ note = "x" }
    Assert-Equal $result.StatusCode 409 "Resolved complaint cannot be resolved again"

    $script:authToken = $ringTokens.one
    $result = Invoke-ApiRequest GET "/api/accounts/me"
    Assert-Equal ([long]$result.Data.account.balancePaise) ($oneBalanceBefore + 10000) "Victim receives the refund"
    $result = Invoke-ApiRequest GET "/api/complaints/mine"
    Assert-Equal @($result.Data.complaints)[0].status "refunded" "Customer sees the refund"

    # ------------------------------------------------------------
    # Milestone 35: market surveillance. The three ring accounts share
    # a device ("farm"), so trades among them are wash trades, and
    # passing SBIN one -> two -> three -> one is circular trading.
    # ------------------------------------------------------------

    $ringUserIds = @{}
    foreach ($name in @("one", "two", "three")) {
        $script:authToken = $ringTokens[$name]
        $ringUserIds[$name] = [string](Invoke-ApiRequest GET "/api/auth/me").Data.user.userId
        $result = Invoke-ApiRequest POST "/api/trading/funds" @{ direction = "add"; amountPaise = "300000"; upiPin = $ringPin }
        Assert-Equal $result.StatusCode 200 "Ring '$name' adds trading funds"
        $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "buy"; orderType = "market"; quantity = "2" }
        Assert-Equal $result.Data.order.status "filled" "Ring '$name' buys SBIN"
    }

    # Each pair trades at a price inside the market maker's spread, so
    # the two ring members trade with each other.
    function Invoke-RingTrade {
        param([string]$Seller, [string]$Buyer)
        $script:authToken = $ringTokens[$Seller]
        $quote = (Invoke-ApiRequest GET "/api/market/instruments/SBIN").Data
        $price = [long]$quote.bestBidPaise + 5
        Assert-True ($price -lt [long]$quote.bestAskPaise) "Free price inside the spread"
        $sell = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "sell"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]$price }
        Assert-Equal $sell.Data.order.status "open" "Ring '$Seller' offers one share"
        $script:authToken = $ringTokens[$Buyer]
        $buy = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "buy"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]$price }
        Assert-Equal $buy.Data.order.status "filled" "Ring '$Buyer' buys it from ring '$Seller'"
    }
    Invoke-RingTrade "one" "two"
    Invoke-RingTrade "two" "three"
    Invoke-RingTrade "three" "one"

    # Ring three floods the book with orders it cancels: 33 orders, 3 traded.
    $script:authToken = $ringTokens.three
    $sbinBand = [long](Invoke-ApiRequest GET "/api/market/instruments/SBIN").Data.bandLowerPaise
    for ($index = 0; $index -lt 30; $index++) {
        $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "buy"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]$sbinBand }
        Invoke-ApiRequest POST "/api/trading/orders/$($result.Data.order.orderId)/cancel" | Out-Null
        # Stay under the order-rate limit (10 orders per second).
        Start-Sleep -Milliseconds 200
    }

    $result = Invoke-ApiRequest POST "/api/admin/surveillance/scan"
    Assert-Equal $result.StatusCode 403 "Customer cannot run a surveillance scan"
    $result = Invoke-ApiRequest GET "/api/admin/surveillance/alerts"
    Assert-Equal $result.StatusCode 403 "Customer cannot list surveillance alerts"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/scan"
    Assert-Equal $result.StatusCode 200 "Administrator runs a surveillance scan"
    $newAlerts = @($result.Data.newAlerts)
    $ourIds = @($ringUserIds.one, $ringUserIds.two, $ringUserIds.three)
    $wash = @($newAlerts | Where-Object { $_.type -eq "wash_trade" -and $_.symbol -eq "SBIN" -and $ourIds -contains $_.userId })
    Assert-Equal $wash.Count 3 "Wash trades between each linked pair"
    $circle = @($newAlerts | Where-Object { $_.type -eq "circular_trading" -and $ourIds -contains $_.userId })
    Assert-Equal $circle.Count 1 "Circular trading found by Tarjan SCC"
    Assert-Equal @($circle[0].relatedUsers).Count 2 "Circle has three members"
    $otr = @($newAlerts | Where-Object { $_.type -eq "high_order_to_trade" -and $_.userId -eq $ringUserIds.three })
    Assert-Equal $otr.Count 1 "High order-to-trade ratio flagged"
    $sbinChange = @($result.Data.stageChanges | Where-Object { $_.symbol -eq "SBIN" })
    Assert-Equal $sbinChange[0].stage "asm1" "SBIN moved to ASM stage 1 automatically"

    $result = Invoke-ApiRequest POST "/api/admin/surveillance/scan"
    $repeat = @($result.Data.newAlerts | Where-Object { $ourIds -contains $_.userId })
    Assert-Equal $repeat.Count 0 "A second scan raises no duplicate alerts"

    $result = Invoke-ApiRequest GET "/api/admin/surveillance/alerts?status=open&limit=500"
    Assert-Equal $result.StatusCode 200 "Administrator lists open alerts"
    Assert-True (@($result.Data.alerts | Where-Object { $_.alertId -eq $wash[0].alertId }).Count -eq 1) "Open alerts include the wash trade"
    $result = Invoke-ApiRequest GET "/api/admin/surveillance/alerts?status=bogus"
    Assert-Equal $result.StatusCode 400 "Unknown alert status rejected"
    $result = Invoke-ApiRequest GET "/api/admin/surveillance/alerts?userId=$($ringUserIds.three)&status=all"
    Assert-True (@($result.Data.alerts | Where-Object { $_.userId -ne $ringUserIds.three }).Count -eq 0 -and @($result.Data.alerts).Count -ge 1) "Alerts filtered by user"

    $washId = [string]$wash[0].alertId
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/alerts/$washId/investigate"
    Assert-Equal $result.Data.alert.status "investigating" "Alert under investigation"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/alerts/$washId/close"
    Assert-Equal $result.StatusCode 400 "Closing needs a note"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/alerts/$washId/escalate" @{ note = "Reported to the exchange" }
    Assert-Equal $result.Data.alert.status "escalated" "Alert escalated"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/alerts/$washId/close" @{ note = "Accounts suspended" }
    Assert-Equal $result.Data.alert.status "closed" "Alert closed"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/alerts/$washId/close" @{ note = "Again" }
    Assert-Equal $result.StatusCode 409 "Closed alert cannot change"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/alerts/$washId/delete"
    Assert-Equal $result.StatusCode 404 "Unknown alert action"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/alerts/99999999999/investigate"
    Assert-Equal $result.StatusCode 404 "Unknown alert"

    # ASM: customers see the stage; stage 2 allows limit orders only.
    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/market/instruments/SBIN"
    # ASM 1, or ASM 2 if alerts from an earlier interrupted run were raised too.
    Assert-True (@("asm1", "asm2") -contains $result.Data.surveillanceStage) "Customers see the ASM stage"
    $close = [long]$result.Data.previousClosePaise
    Assert-True (([long]$result.Data.bandUpperPaise - $close) -le ($close * 5 / 100)) "ASM 1 narrows the band to 5%"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/asm" @{ symbol = "SBIN"; stage = "asm2" }
    Assert-Equal $result.StatusCode 400 "ASM needs a reason"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/asm" @{ symbol = "SBIN"; stage = "asm9"; reason = "x" }
    Assert-Equal $result.StatusCode 400 "Unknown ASM stage rejected"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/asm" @{ symbol = "NOPE"; stage = "asm1"; reason = "x" }
    Assert-Equal $result.StatusCode 404 "ASM for an unknown stock"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/asm" @{ symbol = "SBIN"; stage = "asm2"; reason = "Wash and circular trading" }
    Assert-Equal $result.Data.instrument.surveillanceStage "asm2" "Administrator moves SBIN to ASM stage 2"

    $script:authToken = $payerToken
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "buy"; orderType = "market"; quantity = "1" }
    Assert-Equal $result.Data.code "LIMIT_ONLY" "ASM 2: market orders rejected"
    $result = Invoke-ApiRequest GET "/api/market/instruments/SBIN"
    Assert-True (([long]$result.Data.bandUpperPaise - $close) -le ($close * 2 / 100)) "ASM 2 narrows the band to 2%"

    # Suspension: open orders are cancelled and new ones refused.
    $script:authToken = $ringTokens.three
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "SBIN"; side = "buy"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]$result.Data.bandLowerPaise }
    Assert-Equal $result.Data.order.status "open" "Ring three has an open order"
    $suspectOrderId = [string]$result.Data.order.orderId

    $result = Invoke-ApiRequest POST "/api/admin/surveillance/users/$($ringUserIds.one)/suspend" @{ reason = "x" }
    Assert-Equal $result.StatusCode 403 "Customer cannot suspend trading"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/users/$($ringUserIds.three)/suspend"
    Assert-Equal $result.StatusCode 400 "Suspension needs a reason"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/users/$($ringUserIds.three)/suspend" @{ reason = "Circular trading in SBIN" }
    Assert-Equal $result.StatusCode 200 "Administrator suspends trading"
    Assert-Equal ([int]$result.Data.cancelledOrders) 1 "Suspension cancels open orders"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/users/$($ringUserIds.three)/suspend" @{ reason = "Again" }
    Assert-Equal $result.StatusCode 409 "Already suspended"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/users/99999999999/suspend" @{ reason = "x" }
    Assert-Equal $result.StatusCode 404 "Unknown user"

    $script:authToken = $ringTokens.three
    $result = Invoke-ApiRequest GET "/api/trading/orders?status=all"
    $suspect = @($result.Data.orders | Where-Object { $_.orderId -eq $suspectOrderId })[0]
    Assert-Equal $suspect.status "cancelled" "Open order cancelled on suspension"
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "ITC"; side = "buy"; orderType = "market"; quantity = "1" }
    Assert-Equal $result.StatusCode 403 "Suspended account cannot place orders"
    Assert-Equal $result.Data.code "TRADING_SUSPENDED" "TRADING_SUSPENDED code"
    $result = Invoke-ApiRequest GET "/api/trading/account"
    Assert-True ([bool]$result.Data.suspended) "Customer sees the suspension"
    $result = Invoke-ApiRequest POST "/api/trading/funds" @{ direction = "withdraw"; amountPaise = "10000"; upiPin = $ringPin }
    Assert-Equal $result.StatusCode 200 "Suspended account can still withdraw funds"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/surveillance/dashboard"
    Assert-Equal $result.StatusCode 200 "Surveillance dashboard"
    Assert-True (@($result.Data.suspendedAccounts | Where-Object { $_.userId -eq $ringUserIds.three }).Count -eq 1) "Dashboard lists the suspended account"
    Assert-True (@($result.Data.asmStocks | Where-Object { $_.symbol -eq "SBIN" -and $_.stage -eq "asm2" }).Count -eq 1) "Dashboard lists ASM stocks"
    Assert-True ([int]$result.Data.activeByType.circular_trading -ge 1) "Dashboard counts alerts by type"

    $result = Invoke-ApiRequest POST "/api/admin/surveillance/users/$($ringUserIds.three)/reinstate" @{ reason = "Investigation complete" }
    Assert-Equal $result.StatusCode 200 "Trading reinstated"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/users/$($ringUserIds.three)/reinstate" @{ reason = "Again" }
    Assert-Equal $result.StatusCode 409 "Not suspended"

    # Market integrity: stock halt, market-wide halt, insiders' trading
    # window, order-rate limit and kill switch.
    $script:authToken = $payerToken
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/halt" @{ symbol = "ITC"; reason = "x" }
    Assert-Equal $result.StatusCode 403 "Customer cannot halt trading"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/halt" @{ symbol = "ITC" }
    Assert-Equal $result.StatusCode 400 "Halt needs a reason"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/halt" @{ symbol = "NOPE"; reason = "x" }
    Assert-Equal $result.StatusCode 404 "Halt of an unknown stock"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/halt" @{ symbol = "ITC"; reason = "Pending announcement" }
    Assert-Equal $result.StatusCode 200 "Administrator halts ITC"
    Assert-True ([bool]$result.Data.instrument.halted) "ITC shows as halted"

    $script:authToken = $payerToken
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "ITC"; side = "buy"; orderType = "market"; quantity = "1" }
    Assert-Equal $result.StatusCode 409 "Orders in a halted stock refused"
    Assert-Equal $result.Data.code "TRADING_HALTED" "TRADING_HALTED code"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/resume" @{ symbol = "ITC"; reason = "Announcement out" }
    Assert-Equal $result.StatusCode 200 "ITC resumed"
    Assert-True (-not [bool]$result.Data.instrument.halted) "ITC no longer halted"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/resume" @{ symbol = "ITC" }
    Assert-Equal $result.StatusCode 409 "ITC was not halted"

    $result = Invoke-ApiRequest POST "/api/admin/surveillance/halt" @{ reason = "Test halt" }
    Assert-Equal $result.StatusCode 400 "Market-wide halt needs minutes"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/halt" @{ reason = "Test halt"; minutes = "5" }
    Assert-Equal $result.StatusCode 200 "Administrator halts the whole market"

    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/market/status"
    Assert-True ([bool]$result.Data.halted -and $result.Data.session -eq "Halted") "Market status shows the halt"
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "ITC"; side = "buy"; orderType = "market"; quantity = "1" }
    Assert-Equal $result.Data.code "MARKET_HALTED" "Market-wide halt refuses orders"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/surveillance/dashboard"
    Assert-Equal $result.Data.marketHalt.reason "Test halt" "Dashboard shows the market halt"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/resume" @{ reason = "Test over" }
    Assert-Equal $result.StatusCode 200 "Market resumed"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/resume" @{ reason = "Again" }
    Assert-Equal $result.StatusCode 409 "Market was not halted"
    $script:authToken = $payerToken
    $result = Invoke-ApiRequest GET "/api/market/status"
    Assert-True (-not [bool]$result.Data.halted -and [bool]$result.Data.open) "Market open again"

    # Insider trading: ring two becomes a designated person of INFY.
    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/insiders" @{ userId = $ringUserIds.two; symbol = "INFY"; relation = "Director" }
    Assert-Equal $result.StatusCode 201 "Designated person added"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/insiders" @{ userId = $ringUserIds.two; symbol = "INFY"; relation = "Director" }
    Assert-Equal $result.StatusCode 409 "Designated only once"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/insiders" @{ userId = "99999999999"; symbol = "INFY"; relation = "Director" }
    Assert-Equal $result.StatusCode 404 "Unknown user cannot be designated"
    $result = Invoke-ApiRequest GET "/api/admin/surveillance/insiders"
    Assert-True (@($result.Data.designatedPersons | Where-Object { $_.userId -eq $ringUserIds.two -and $_.symbol -eq "INFY" }).Count -eq 1) "Designated persons listed"

    $result = Invoke-ApiRequest POST "/api/admin/surveillance/trading-window" @{ symbol = "INFY"; closed = $true }
    Assert-Equal $result.StatusCode 400 "Closing a window needs a reason"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/trading-window" @{ symbol = "INFY"; closed = $true; reason = "Quarterly results" }
    Assert-Equal $result.StatusCode 200 "INFY trading window closed"

    $script:authToken = $ringTokens.two
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "INFY"; side = "buy"; orderType = "market"; quantity = "1" }
    Assert-Equal $result.StatusCode 403 "Insider cannot trade during the closed window"
    Assert-Equal $result.Data.code "TRADING_WINDOW_CLOSED" "TRADING_WINDOW_CLOSED code"
    $result = Invoke-ApiRequest GET "/api/market/instruments/INFY"
    Assert-True ([bool]$result.Data.tradingWindowClosed) "Quote shows the closed window"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/surveillance/alerts?userId=$($ringUserIds.two)&status=active"
    Assert-True (@($result.Data.alerts | Where-Object { $_.type -eq "insider_trading" -and $_.symbol -eq "INFY" }).Count -eq 1) "Insider trading attempt raised an alert"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/trading-window" @{ symbol = "INFY"; closed = $false }
    Assert-True (-not [bool]$result.Data.instrument.tradingWindowClosed) "INFY trading window opened"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/insiders/remove" @{ userId = $ringUserIds.two; symbol = "INFY" }
    Assert-Equal $result.StatusCode 200 "Designated person removed"
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/insiders/remove" @{ userId = $ringUserIds.two; symbol = "INFY" }
    Assert-Equal $result.StatusCode 404 "Not a designated person any more"

    # Order-rate limit: at most 10 orders a second.
    $script:authToken = $ringTokens.one
    $cheapBand = [long](Invoke-ApiRequest GET "/api/market/instruments/IDFCFIRSTB").Data.bandLowerPaise
    $accepted = 0
    $limited = 0
    for ($index = 0; $index -lt 15; $index++) {
        $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "IDFCFIRSTB"; side = "buy"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]$cheapBand }
        if ($result.StatusCode -eq 201) { $accepted++ }
        if ($result.StatusCode -eq 429 -and $result.Data.code -eq "RATE_LIMITED") { $limited++ }
    }
    Assert-True ($accepted -le 10 -and $limited -ge 5) "Order-rate limit refuses the 11th order in a second (429)"

    # Kill switch: cancel everything and stop trading for the day.
    $result = Invoke-ApiRequest POST "/api/trading/kill-switch" @{ confirm = $false }
    Assert-Equal $result.StatusCode 400 "Kill switch needs confirmation"
    $result = Invoke-ApiRequest POST "/api/trading/kill-switch" @{ confirm = $true }
    Assert-Equal $result.StatusCode 200 "Customer turns on the kill switch"
    Assert-Equal ([int]$result.Data.cancelledOrders) $accepted "Kill switch cancels every open order"
    $result = Invoke-ApiRequest POST "/api/trading/kill-switch" @{ confirm = $true }
    Assert-Equal $result.StatusCode 409 "Kill switch already on"
    Start-Sleep -Milliseconds 1100
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "IDFCFIRSTB"; side = "buy"; orderType = "limit"; quantity = "1"; limitPricePaise = [string]$cheapBand }
    Assert-Equal $result.StatusCode 403 "Kill switch blocks new orders"
    Assert-Equal $result.Data.code "KILL_SWITCH_ACTIVE" "KILL_SWITCH_ACTIVE code"
    $result = Invoke-ApiRequest GET "/api/trading/account"
    Assert-True ([long]$result.Data.killSwitchUntilEpochMs -gt [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) "Account shows the kill switch"

    # Leave the test database as it was: SBIN off ASM, our alerts closed.
    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/surveillance/asm" @{ symbol = "SBIN"; stage = "none" }
    Assert-Equal $result.Data.instrument.surveillanceStage "none" "SBIN taken off ASM"
    $result = Invoke-ApiRequest GET "/api/admin/surveillance/alerts?status=active&limit=500"
    foreach ($alert in @($result.Data.alerts | Where-Object { $ourIds -contains $_.userId })) {
        Invoke-ApiRequest POST "/api/admin/surveillance/alerts/$($alert.alertId)/close" @{ note = "Test run complete" } | Out-Null
    }

    $result = Invoke-ApiRequest GET "/api/admin/audit?limit=200"
    $actions = @($result.Data.entries | ForEach-Object { $_.action })
    foreach ($action in @("surveillance.alert_raised", "surveillance.alert_escalated", "surveillance.stage_asm2",
                          "trading.suspended", "trading.reinstated", "market.stock_halted", "market.halted",
                          "market.resumed", "insider.designated", "insider.window_closed", "trading.kill_switch")) {
        Assert-True ($actions -contains $action) "Audit log records $action"
    }

    $script:authToken = $ringTokens.two
    $result = Invoke-ApiRequest GET "/api/admin/audit"
    Assert-Equal $result.StatusCode 403 "Customer cannot read the audit log"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/audit?limit=200"
    Assert-Equal $result.StatusCode 200 "Administrator reads the audit log"
    $actions = @($result.Data.entries | ForEach-Object { $_.action })
    foreach ($action in @("payment.approved", "payment.rejected", "payment.cancelled",
                          "account.frozen", "account.unfrozen", "complaint.filed",
                          "complaint.refunded", "account.blacklisted")) {
        Assert-True ($actions -contains $action) "Audit log records $action"
    }

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest GET "/api/admin/ledger/reconcile"
    Assert-True ([bool]$result.Data.balanced) "Ledger still balanced after restart"

    $adminMe = Invoke-ApiRequest GET "/api/auth/me"
    Assert-Equal $adminMe.StatusCode 200 "Admin session survives API restart"
    Assert-Equal $adminMe.Data.user.role "admin" "Admin role survives API restart"

    # ------------------------------------------------------------
    # Milestone 36: investor features. GTT, SIP, corporate actions,
    # capital gains and the contract note.
    # ------------------------------------------------------------
    $investorToken = New-TestCustomer "investor"
    $script:authToken = $investorToken
    $script:deviceId = "dev-investor-$runId"
    $result = Invoke-ApiRequest POST "/api/accounts" @{ upiId = "investor$customerTag@finbank"; fullName = "Asha Investor" }
    Assert-Equal $result.StatusCode 201 "Investor opens a UPI account"
    $investorPin = "614093"
    Invoke-ApiRequest POST "/api/accounts/me/pin" @{ newPin = $investorPin } | Out-Null
    $result = Invoke-ApiRequest POST "/api/trading/funds" @{ direction = "add"; amountPaise = "600000"; upiPin = $investorPin }
    Assert-Equal $result.StatusCode 200 "Investor adds trading funds"

    # Leaves the last ITC price at the bid, below the best offer.
    function Invoke-ItcBuyThenSell {
        $buy = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "ITC"; side = "buy"; orderType = "market"; quantity = "1" }
        Assert-Equal $buy.Data.order.status "filled" "Market buy of ITC"
        $sell = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "ITC"; side = "sell"; orderType = "market"; quantity = "1" }
        Assert-Equal $sell.Data.order.status "filled" "Market sell of ITC"
    }

    $result = Invoke-ApiRequest POST "/api/trading/gtt" @{ symbol = "ITC"; type = "weird"; side = "buy"; quantity = "1"; triggerPricePaise = "100"; limitPricePaise = "100" }
    Assert-Equal $result.StatusCode 400 "GTT type must be single or oco"

    Invoke-ItcBuyThenSell
    $itc = (Invoke-ApiRequest GET "/api/market/instruments/ITC").Data
    $ask = [long]$itc.bestAskPaise
    Assert-True ([long]$itc.lastPricePaise -lt $ask) "Last ITC price is below the offer"

    $result = Invoke-ApiRequest POST "/api/trading/gtt" @{ symbol = "ITC"; type = "single"; side = "buy"; quantity = "1"; triggerPricePaise = [string]$ask; limitPricePaise = [string]($ask * 2) }
    Assert-Equal $result.Data.code "LIMIT_TOO_FAR" "GTT limit must be near its trigger"
    $result = Invoke-ApiRequest POST "/api/trading/gtt" @{ symbol = "ITC"; type = "oco"; side = "buy"; quantity = "1"; triggerPricePaise = "100"; limitPricePaise = "100"; targetTriggerPaise = [string]($ask + 100); targetLimitPaise = [string]($ask + 100) }
    Assert-Equal $result.Data.code "OCO_SELL_ONLY" "OCO GTT must be a sell"

    $result = Invoke-ApiRequest POST "/api/trading/gtt" @{ symbol = "ITC"; type = "single"; side = "buy"; quantity = "1"; triggerPricePaise = [string]$ask; limitPricePaise = [string]($ask + 100) }
    Assert-Equal $result.StatusCode 201 "Breakout GTT created"
    $breakoutId = [string]$result.Data.gtt.gttId
    $result = Invoke-ApiRequest GET "/api/trading/account"
    Assert-Equal ([string]$result.Data.blockedPaise) "0" "A GTT blocks no money"

    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "ITC"; side = "buy"; orderType = "market"; quantity = "1" }
    Assert-Equal $result.Data.order.status "filled" "Buy at the offer reaches the trigger"
    $result = Invoke-ApiRequest GET "/api/trading/gtt"
    $breakout = @($result.Data.gtts | Where-Object { $_.gttId -eq $breakoutId })[0]
    Assert-Equal $breakout.status "triggered" "GTT triggered"
    Assert-True (-not [string]::IsNullOrEmpty($breakout.orderId)) "GTT placed its order"

    # OCO exit on one of the shares: target at the offer.
    $sell = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "ITC"; side = "sell"; orderType = "market"; quantity = "1" }
    Assert-Equal $sell.Data.order.status "filled" "Sell one at the bid"
    $itc = (Invoke-ApiRequest GET "/api/market/instruments/ITC").Data
    $ask = [long]$itc.bestAskPaise
    $stop = [long]([math]::Floor([long]$itc.lastPricePaise * 0.95 / 5) * 5)
    $result = Invoke-ApiRequest POST "/api/trading/gtt" @{ symbol = "ITC"; type = "oco"; side = "sell"; quantity = "1"; triggerPricePaise = [string]$stop; limitPricePaise = [string]$stop; targetTriggerPaise = [string]$ask; targetLimitPaise = [string]([math]::Floor($ask * 0.95 / 5) * 5) }
    Assert-Equal $result.StatusCode 201 "OCO GTT created"
    $ocoId = [string]$result.Data.gtt.gttId
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "ITC"; side = "buy"; orderType = "market"; quantity = "1" }
    $result = Invoke-ApiRequest GET "/api/trading/gtt"
    $oco = @($result.Data.gtts | Where-Object { $_.gttId -eq $ocoId })[0]
    Assert-True ($oco.status -eq "triggered" -and $oco.triggeredLeg -eq "target") "OCO target leg fired"

    $result = Invoke-ApiRequest POST "/api/trading/gtt" @{ symbol = "ITC"; type = "single"; side = "buy"; quantity = "1"; triggerPricePaise = [string]($stop - 500); limitPricePaise = [string]($stop - 500) }
    $farId = [string]$result.Data.gtt.gttId
    $result = Invoke-ApiRequest POST "/api/trading/gtt/$farId/cancel"
    Assert-Equal $result.StatusCode 200 "GTT cancelled"
    $result = Invoke-ApiRequest POST "/api/trading/gtt/$farId/cancel"
    Assert-Equal $result.StatusCode 404 "Cancelled GTT is not active"

    # Stock SIP.
    $result = Invoke-ApiRequest POST "/api/trading/sips" @{ symbol = "ITC"; amountPaise = "100000"; frequency = "yearly" }
    Assert-Equal $result.StatusCode 422 "SIP frequency checked"
    $result = Invoke-ApiRequest POST "/api/trading/sips" @{ symbol = "ITC"; amountPaise = "100000"; frequency = "monthly" }
    Assert-Equal $result.StatusCode 201 "Monthly SIP of Rs 1,000 started"
    $sipId = [string]$result.Data.sip.sipId

    $result = Invoke-ApiRequest POST "/api/admin/investor/run-scheduled"
    Assert-Equal $result.StatusCode 403 "Customer cannot run scheduled jobs"
    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/investor/run-scheduled"
    Assert-True ([int]$result.Data.sipOrders -ge 1) "Scheduler buys the SIP instalment"

    $script:authToken = $investorToken
    $result = Invoke-ApiRequest GET "/api/trading/sips"
    $sip = @($result.Data.sips | Where-Object { $_.sipId -eq $sipId })[0]
    Assert-Equal ([int]$sip.instalments) 1 "One instalment bought"
    Assert-True ([long]$sip.investedPaise -gt 0 -and [long]$sip.investedPaise -le 100000) "Invested within the SIP amount"
    Assert-True (([long]$sip.nextRunAtEpochMs - [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) -gt 27 * 86400000) "Next instalment next month"
    $result = Invoke-ApiRequest GET "/api/trading/sips/$sipId/runs"
    Assert-Equal @($result.Data.runs)[0].status "placed" "SIP run history"
    $result = Invoke-ApiRequest POST "/api/trading/sips/$sipId/pause"
    Assert-Equal $result.Data.sip.status "paused" "SIP paused"
    $result = Invoke-ApiRequest POST "/api/trading/sips/$sipId/pause"
    Assert-Equal $result.StatusCode 409 "Already paused"
    $result = Invoke-ApiRequest POST "/api/trading/sips/$sipId/resume"
    Assert-Equal $result.Data.sip.status "active" "SIP resumed"
    $result = Invoke-ApiRequest POST "/api/trading/sips/$sipId/cancel"
    Assert-Equal $result.Data.sip.status "cancelled" "SIP cancelled"

    # Corporate actions: a dividend on ITC.
    $result = Invoke-ApiRequest GET "/api/trading/holdings"
    $itcHeld = [long](@($result.Data.holdings | Where-Object { $_.symbol -eq "ITC" })[0].quantity)
    Assert-True ($itcHeld -ge 1) "Investor holds ITC"
    $cashBefore = [long](Invoke-ApiRequest GET "/api/trading/account").Data.cashPaise

    $result = Invoke-ApiRequest POST "/api/admin/corporate-actions" @{ symbol = "ITC"; type = "dividend"; dividendPerSharePaise = "500"; recordDate = "2026-12-23" }
    Assert-Equal $result.StatusCode 403 "Customer cannot announce corporate actions"

    $script:authToken = $adminToken
    $result = Invoke-ApiRequest POST "/api/admin/corporate-actions" @{ symbol = "ITC"; type = "split"; ratioFrom = "2"; ratioTo = "3"; recordDate = "2026-12-23" }
    Assert-Equal $result.StatusCode 400 "Split must give whole shares"
    $result = Invoke-ApiRequest POST "/api/admin/corporate-actions" @{ symbol = "ITC"; type = "bonus"; ratioFrom = "1"; ratioTo = "1"; recordDate = "2026-12-23" }
    Assert-Equal $result.StatusCode 201 "Bonus announced"
    $result = Invoke-ApiRequest POST "/api/admin/corporate-actions/$($result.Data.corporateAction.actionId)/cancel"
    Assert-Equal $result.StatusCode 200 "Announced bonus cancelled"

    $result = Invoke-ApiRequest POST "/api/admin/corporate-actions" @{ symbol = "ITC"; type = "dividend"; dividendPerSharePaise = "500"; recordDate = "2026-12-23"; notes = "Interim dividend" }
    Assert-Equal $result.StatusCode 201 "Dividend announced"
    $dividendId = [string]$result.Data.corporateAction.actionId
    $result = Invoke-ApiRequest POST "/api/admin/corporate-actions/$dividendId/execute"
    Assert-Equal $result.StatusCode 200 "Dividend paid"
    Assert-True ([int]$result.Data.holders -ge 1) "Paid to every holder"
    $result = Invoke-ApiRequest POST "/api/admin/corporate-actions/$dividendId/execute"
    Assert-Equal $result.StatusCode 409 "A dividend is paid once"

    $script:authToken = $investorToken
    $result = Invoke-ApiRequest GET "/api/trading/corporate-actions"
    $paid = @($result.Data.entitlements | Where-Object { $_.action.actionId -eq $dividendId })[0]
    Assert-Equal ([string]$paid.netPaise) ([string]($itcHeld * 500)) "Dividend of Rs 5 a share credited"
    $cashAfter = [long](Invoke-ApiRequest GET "/api/trading/account").Data.cashPaise
    Assert-Equal ($cashAfter - $cashBefore) ($itcHeld * 500) "Dividend reaches trading cash"
    $result = Invoke-ApiRequest GET "/api/market/corporate-actions?symbol=ITC"
    Assert-True (@($result.Data.corporateActions | Where-Object { $_.actionId -eq $dividendId }).Count -eq 1) "Corporate actions listed for the stock"

    # Capital gains and contract note.
    $result = Invoke-ApiRequest POST "/api/trading/orders" @{ symbol = "ITC"; side = "sell"; orderType = "market"; quantity = "1" }
    Assert-Equal $result.Data.order.status "filled" "Investor sells one ITC share"
    $result = Invoke-ApiRequest GET "/api/trading/capital-gains"
    Assert-Equal $result.StatusCode 200 "Capital gains report"
    Assert-True (@($result.Data.lines | Where-Object { $_.symbol -eq "ITC" -and $_.term -eq "short" }).Count -ge 1) "Short-term ITC gain lines (FIFO)"
    Assert-True (@($result.Data.openLots | Where-Object { $_.symbol -eq "ITC" }).Count -ge 1) "Open lots listed"
    $result = Invoke-ApiRequest GET "/api/trading/capital-gains?fy=2026-28"
    Assert-Equal $result.StatusCode 400 "Financial year checked"

    $csvRequest = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, "$baseUrl/api/trading/capital-gains?format=csv")
    $csvRequest.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new("Bearer", $investorToken)
    $csvResponse = $client.SendAsync($csvRequest).GetAwaiter().GetResult()
    $csvText = $csvResponse.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    Assert-True ($csvText.StartsWith("Symbol,Quantity") -and $csvText.Contains("ITC")) "Capital gains CSV download"
    $csvResponse.Dispose()
    $csvRequest.Dispose()

    $result = Invoke-ApiRequest GET "/api/trading/contract-note"
    Assert-Equal $result.StatusCode 200 "Contract note for today"
    Assert-True (@($result.Data.trades).Count -ge 6) "Contract note lists today's trades"
    Assert-True ([long]$result.Data.charges.totalPaise -gt 0 -and [long]$result.Data.charges.sttPaise -gt 0) "Contract note charges"
    $result = Invoke-ApiRequest GET "/api/trading/contract-note?date=2026-02-30"
    Assert-Equal $result.StatusCode 400 "Contract note date checked"

    # Milestone 37: the landing page's public market snapshot needs no sign-in
    # and carries no user data.
    $script:authToken = $null
    $result = Invoke-ApiRequest GET "/api/public/market"
    Assert-Equal $result.StatusCode 200 "Public market snapshot without sign-in"
    Assert-True ([int]$result.Data.stockCount -ge 87 -and @($result.Data.indices).Count -ge 1) "Snapshot lists stocks and indices"
    $sample = @($result.Data.stocks | Where-Object { $_.symbol -eq "ITC" })[0]
    Assert-True ([long]$sample.lastPricePaise -gt 0 -and $null -eq $sample.userId) "Snapshot has prices and nothing about users"
    $result = Invoke-ApiRequest GET "/api/market/instruments"
    Assert-Equal $result.StatusCode 401 "Full market data still needs sign-in"

    $script:authToken = $adminToken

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