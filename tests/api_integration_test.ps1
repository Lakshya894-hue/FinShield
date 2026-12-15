param(
    [Parameter(Mandatory = $true)]
    [string]$ServerPath
)

$ErrorActionPreference = "Stop"

$baseUrl = "http://127.0.0.1:8080"
$server = $null
$client = $null

# Always use the isolated database for API integration tests.
$env:FINSHIELD_DB_NAME = "finshield_api_test_db"

if ([string]::IsNullOrWhiteSpace($env:FINSHIELD_DB_PASSWORD)) {
    throw "FINSHIELD_DB_PASSWORD is not configured."
}

if (-not (Test-Path -LiteralPath $ServerPath)) {
    throw "API executable not found: $ServerPath"
}

$resolvedServerPath = (Resolve-Path -LiteralPath $ServerPath).Path
$serverWorkingDirectory = Split-Path -Parent $resolvedServerPath
$logPrefix = Join-Path $env:TEMP (
    "finshield-api-integration-" + [guid]::NewGuid().ToString("N")
)

Add-Type -AssemblyName System.Net.Http

# Short per-request timeout prevents the readiness loop from exceeding
# the CTest timeout when the API fails to start.
$client = [System.Net.Http.HttpClient]::new()
$client.Timeout = [TimeSpan]::FromSeconds(2)

function Invoke-ApiRequest {
    param(
        [string]$Method,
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

        $response = $client.SendAsync(
            $request
        ).GetAwaiter().GetResult()

        try {
            $statusCode = [int]$response.StatusCode
            $content = $response.Content.ReadAsStringAsync().
                GetAwaiter().GetResult()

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

function Get-ApiStartupLogs {
    param([string]$Label)

    $stdoutPath = "$logPrefix-$Label.stdout.log"
    $stderrPath = "$logPrefix-$Label.stderr.log"

    $parts = @()

    if (Test-Path -LiteralPath $stdoutPath) {
        $parts += "--- API stdout ($stdoutPath) ---"
        $parts += Get-Content -LiteralPath $stdoutPath -Raw
    }

    if (Test-Path -LiteralPath $stderrPath) {
        $parts += "--- API stderr ($stderrPath) ---"
        $parts += Get-Content -LiteralPath $stderrPath -Raw
    }

    return ($parts -join [Environment]::NewLine)
}

function Start-FinShieldApi {
    param([string]$Label)

    $stdoutPath = "$logPrefix-$Label.stdout.log"
    $stderrPath = "$logPrefix-$Label.stderr.log"

    Remove-Item -LiteralPath $stdoutPath, $stderrPath `
        -Force -ErrorAction SilentlyContinue

    Write-Host "Starting FinShield API ($Label)..."

    try {
        $process = Start-Process `
            -FilePath $resolvedServerPath `
            -WorkingDirectory $serverWorkingDirectory `
            -PassThru `
            -WindowStyle Hidden `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath
    }
    catch {
        throw "Could not launch FinShield API: $($_.Exception.Message)"
    }

    if ($null -eq $process) {
        throw "Start-Process did not return an API process."
    }

    $ready = $false
    $lastError = $null

    # 30 attempts, 2-second HTTP timeout, plus a short pause.
    for ($i = 0; $i -lt 30; $i++) {
        $process.Refresh()

        if ($process.HasExited) {
            $logs = Get-ApiStartupLogs -Label $Label
            throw "API process exited during startup (exit code $($process.ExitCode)).`n$logs"
        }

        try {
            $health = Invoke-ApiRequest GET "/api/health"

            if ($health.StatusCode -eq 200) {
                $ready = $true
                break
            }

            $lastError = "Health endpoint returned HTTP $($health.StatusCode)."
        }
        catch {
            $lastError = $_.Exception.Message
        }

        Start-Sleep -Milliseconds 200
    }

    if (-not $ready) {
        $process.Refresh()
        $logs = Get-ApiStartupLogs -Label $Label

        if ($process.HasExited) {
            throw "API exited before becoming ready (exit code $($process.ExitCode)). Last request error: $lastError`n$logs"
        }

        throw "API did not become ready within the startup window. Last request error: $lastError`n$logs"
    }

    Write-Host "[PASS] API process starts ($Label)"
    return $process
}

function Stop-FinShieldApi {
    param([System.Diagnostics.Process]$Process)

    if ($null -eq $Process) {
        return
    }

    try {
        $Process.Refresh()

        if (-not $Process.HasExited) {
            Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
            [void]$Process.WaitForExit(10000)
        }
    }
    finally {
        $Process.Dispose()
    }
}

function Wait-ForApiPortRelease {
    for ($i = 0; $i -lt 40; $i++) {
        $listener = Get-NetTCPConnection `
            -LocalAddress 127.0.0.1 `
            -LocalPort 8080 `
            -State Listen `
            -ErrorAction SilentlyContinue

        if (-not $listener) {
            return $true
        }

        Start-Sleep -Milliseconds 250
    }

    return $false
}

try {
    # Refuse to interfere with a manually started API process.
    $existingListener = Get-NetTCPConnection `
        -LocalAddress 127.0.0.1 `
        -LocalPort 8080 `
        -State Listen `
        -ErrorAction SilentlyContinue

    if ($existingListener) {
        throw "Port 8080 is already occupied. Stop the existing FinShield API before running integration tests."
    }

    $server = Start-FinShieldApi -Label "initial"

    $health = Invoke-ApiRequest GET "/api/health"
    Assert-Equal $health.StatusCode 200 "Health endpoint HTTP status"
    Assert-Equal $health.Data.status "ok" "Health endpoint"
    Assert-Equal $health.Data.service "FinShield API" "Service name"

    # Capture analytics recovered from the database at startup.
    $baselineResult = Invoke-ApiRequest GET "/api/analytics/summary"

    Assert-Equal $baselineResult.StatusCode 200 `
        "Initial recovered summary HTTP status"

    $baselineSummary = $baselineResult.Data

    $baselineTotal = [long]$baselineSummary.totalSuccessfulTransactions
    $baselineRecentCount = [int]$baselineSummary.recentTransactionCount
    $baselineRecentSum = [long]$baselineSummary.recentAmountSumPaise

    Write-Host "Previously recovered successful transactions: $baselineTotal"

    # Generate unique IDs for every test execution.
    $runId = [long](
        [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 10
    )

    $senderOne = [string]($runId + 501)
    $senderTwo = [string]($runId + 502)
    $senderThree = [string]($runId + 503)
    $recipientId = [string]($runId + 9001)

    # First successful transaction.
    $first = @{
        transactionId  = [string]($runId + 1)
        senderId       = $senderOne
        receiverId     = $recipientId
        amountPaise    = "45000"
        status         = "success"
        idempotencyKey = "api-test-$runId-first"
    }

    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $first
    Assert-Equal $result.StatusCode 201 "First transaction HTTP status"
    Assert-Equal $result.Data.result "recorded" "First transaction recorded"

    # Second successful transaction to the same recipient.
    $second = @{
        transactionId  = [string]($runId + 2)
        senderId       = $senderTwo
        receiverId     = $recipientId
        amountPaise    = "55000"
        status         = "success"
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
        status         = "success"
        idempotencyKey = $first.idempotencyKey
    }

    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $duplicate
    Assert-Equal $result.StatusCode 200 "Duplicate HTTP status"
    Assert-Equal $result.Data.result "duplicate" "Duplicate transaction rejected"

    # Different transaction ID, but same idempotency key.
    $idempotencyDuplicate = @{
        transactionId  = [string]($runId + 6)
        senderId       = $senderOne
        receiverId     = $recipientId
        amountPaise    = "30000"
        status         = "success"
        idempotencyKey = $first.idempotencyKey
    }

    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $idempotencyDuplicate
    Assert-Equal $result.StatusCode 200 "Idempotency duplicate HTTP status"
    Assert-Equal $result.Data.result "duplicate" "Duplicate idempotency key rejected"

    # Failed transaction is persisted, but excluded from analytics.
    $failed = @{
        transactionId = [string]($runId + 3)
        senderId      = $senderThree
        receiverId    = [string]($runId + 9003)
        amountPaise   = "25000"
        status        = "failed"
    }

    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $failed
    Assert-Equal $result.StatusCode 202 "Failed transaction HTTP status"
    Assert-Equal $result.Data.result "ignored" "Failed transaction excluded"

    # Summary after the two successful transactions.
    $summaryResult = Invoke-ApiRequest GET "/api/analytics/summary"
    Assert-Equal $summaryResult.StatusCode 200 "Summary HTTP status"
    $summary = $summaryResult.Data

    $expectedTotal = [string]($baselineTotal + 2)
    $expectedRecentCount = [string]([Math]::Min(100, $baselineRecentCount + 2))

    Assert-Equal $summary.totalSuccessfulTransactions `
        $expectedTotal "Successful transaction count"

    Assert-Equal $summary.recentTransactionCount `
        $expectedRecentCount "Recent transaction count"

    if ($baselineRecentCount -lt 99) {
        $expectedSum = [string]($baselineRecentSum + 100000)

        Assert-Equal $summary.recentAmountSumPaise `
            $expectedSum "Recent amount sum"
    }

    # Recipient analytics.
    $result = Invoke-ApiRequest GET "/api/analytics/recipients/$recipientId"

    Assert-Equal $result.StatusCode 200 "Recipient HTTP status"
    Assert-Equal $result.Data.recipientId $recipientId "Recipient ID"
    Assert-Equal $result.Data.estimatedTransactionCount "2" "Recipient frequency"
    Assert-True $result.Data.possiblySeen "Recipient Bloom Filter membership"

    # Invalid zero amount.
    $zero = @{
        transactionId = [string]($runId + 4)
        senderId      = "501"
        receiverId    = "9004"
        amountPaise   = "0"
        status        = "success"
    }

    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $zero
    Assert-Equal $result.StatusCode 422 "Zero amount rejected"

    # Invalid status.
    $invalid = @{
        transactionId = [string]($runId + 5)
        senderId      = "501"
        receiverId    = "9005"
        amountPaise   = "10000"
        status        = "unknown"
    }

    $result = Invoke-ApiRequest POST "/api/analytics/transactions" $invalid
    Assert-Equal $result.StatusCode 400 "Invalid status rejected"

    # Final consistency check before restart.
    $beforeRestartResult = Invoke-ApiRequest GET "/api/analytics/summary"

    Assert-Equal $beforeRestartResult.StatusCode 200 "Final summary HTTP status"
    $beforeRestart = $beforeRestartResult.Data

    Assert-Equal $beforeRestart.totalSuccessfulTransactions `
        $expectedTotal "Invalid requests did not change transaction count"

    # ==========================================
    # API RESTART AND ANALYTICS RECOVERY TEST
    # ==========================================

    Write-Host "`nStopping FinShield API for recovery test..."

    Stop-FinShieldApi -Process $server
    $server = $null

    $portReleased = Wait-ForApiPortRelease
    Assert-True $portReleased "Previous API process stopped and port released"

    # Start the API again against the same test database.
    $server = Start-FinShieldApi -Label "restart"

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
        Assert-Equal $afterRestart.$field `
            $beforeRestart.$field `
            "Analytics recovery: $field"
    }

    # Verify recipient frequency and Bloom Filter membership after restart.
    $recipientAfterRestart = Invoke-ApiRequest GET `
        "/api/analytics/recipients/$recipientId"

    Assert-Equal $recipientAfterRestart.StatusCode 200 `
        "Recipient recovery HTTP status"

    Assert-Equal $recipientAfterRestart.Data.estimatedTransactionCount `
        "2" "Recipient frequency after restart"

    Assert-True $recipientAfterRestart.Data.possiblySeen `
        "Recipient Bloom Filter recovery"

    Write-Host "`n[PASS] Analytics survived API restart."
    Write-Host "`n========================================"
    Write-Host "All FinShield API integration tests passed!"
    Write-Host "========================================"
}
finally {
    Stop-FinShieldApi -Process $server

    if ($null -ne $client) {
        $client.Dispose()
    }
}
