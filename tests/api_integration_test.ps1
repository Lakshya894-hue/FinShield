param(
    [Parameter(Mandatory = $true)]
    [string]$ServerPath
)

$ErrorActionPreference = "Stop"

$baseUrl = "http://127.0.0.1:8080"
$server = $null

Add-Type -AssemblyName System.Net.Http

$client = [System.Net.Http.HttpClient]::new()
$client.Timeout = [TimeSpan]::FromSeconds(5)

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

try {
    if (-not (Test-Path -LiteralPath $ServerPath)) {
        throw "API executable not found: $ServerPath"
    }

    Write-Host "`nStarting FinShield API..."

    # Ensure the integration test starts with a fresh API process.
    $existingListener = Get-NetTCPConnection `
    -LocalAddress 127.0.0.1 `
    -LocalPort 8080 `
    -State Listen `
    -ErrorAction SilentlyContinue

    if ($existingListener) {
    throw "Port 8080 is already occupied. Stop the existing FinShield API before running integration tests."
    }

    $server = Start-Process `
        -FilePath $ServerPath `
        -PassThru `
        -WindowStyle Hidden

    # Wait for the server to become available.
    $ready = $false

    for ($i = 0; $i -lt 40; $i++) {

        $server.Refresh()

        if ($server.HasExited) {
            throw "The newly started API server exited unexpectedly."
        }

        $server.Refresh()

        if ($server.HasExited) {
            throw "API server exited unexpectedly."
        }

        try {
            $health = Invoke-ApiRequest GET "/api/health"

            if ($health.StatusCode -eq 200) {
                $ready = $true
                break
            }
        }
        catch {
            # Retry until the server starts.
        }

        Start-Sleep -Milliseconds 250
    }

    Assert-True $ready "API server starts"

    Assert-Equal $health.Data.status "ok" "Health endpoint"
    Assert-Equal $health.Data.service "FinShield API" "Service name"

    # First successful transaction.
    $first = @{
        transactionId = "990001"
        senderId      = "501"
        receiverId    = "9001"
        amountPaise   = "45000"
        status        = "success"
    }

    $result = Invoke-ApiRequest POST `
        "/api/analytics/transactions" $first

    Assert-Equal $result.StatusCode 201 "First transaction HTTP status"
    Assert-Equal $result.Data.result "recorded" "First transaction recorded"

    # Second transaction to the same recipient.
    $second = @{
        transactionId = "990002"
        senderId      = "502"
        receiverId    = "9001"
        amountPaise   = "55000"
        status        = "success"
    }

    $result = Invoke-ApiRequest POST `
        "/api/analytics/transactions" $second

    Assert-Equal $result.StatusCode 201 "Second transaction recorded"

    # Duplicate transaction.
    $duplicate = @{
        transactionId = "990001"
        senderId      = "501"
        receiverId    = "9002"
        amountPaise   = "99999"
        status        = "success"
    }

    $result = Invoke-ApiRequest POST `
        "/api/analytics/transactions" $duplicate

    Assert-Equal $result.StatusCode 200 "Duplicate HTTP status"
    Assert-Equal $result.Data.result "duplicate" "Duplicate rejected"

    # Failed transaction.
    $failed = @{
        transactionId = "990003"
        senderId      = "503"
        receiverId    = "9003"
        amountPaise   = "25000"
        status        = "failed"
    }

    $result = Invoke-ApiRequest POST `
        "/api/analytics/transactions" $failed

    Assert-Equal $result.StatusCode 202 "Failed transaction HTTP status"
    Assert-Equal $result.Data.result "ignored" "Failed transaction excluded"

    # Summary.
    $result = Invoke-ApiRequest GET "/api/analytics/summary"

    Assert-Equal $result.StatusCode 200 "Summary HTTP status"

    $summary = $result.Data

    Assert-Equal $summary.totalSuccessfulTransactions "2" "Successful transaction count"
    Assert-Equal $summary.recentTransactionCount "2" "Recent transaction count"
    Assert-Equal $summary.recentAmountSumPaise "100000" "Recent amount sum"
    Assert-Equal $summary.recentAverageAmountPaise "50000" "Recent average"
    Assert-Equal $summary.lifetimeMedianAmountPaise "50000" "Lifetime median"

    # Recipient analytics.
    $result = Invoke-ApiRequest GET "/api/analytics/recipients/9001"

    Assert-Equal $result.StatusCode 200 "Recipient HTTP status"
    Assert-Equal $result.Data.recipientId "9001" "Recipient ID"
    Assert-Equal $result.Data.estimatedTransactionCount "2" "Recipient frequency"

    Assert-True $result.Data.possiblySeen "Recipient Bloom Filter membership"

    # Invalid zero amount.
    $zero = @{
        transactionId = "990004"
        senderId      = "501"
        receiverId    = "9004"
        amountPaise   = "0"
        status        = "success"
    }

    $result = Invoke-ApiRequest POST `
        "/api/analytics/transactions" $zero

    Assert-Equal $result.StatusCode 422 "Zero amount rejected"

    # Invalid status.
    $invalid = @{
        transactionId = "990005"
        senderId      = "501"
        receiverId    = "9005"
        amountPaise   = "10000"
        status        = "unknown"
    }

    $result = Invoke-ApiRequest POST `
        "/api/analytics/transactions" $invalid

    Assert-Equal $result.StatusCode 400 "Invalid status rejected"

    # Final consistency check.
    $result = Invoke-ApiRequest GET "/api/analytics/summary"

    Assert-Equal $result.Data.totalSuccessfulTransactions "2" `
        "Invalid requests did not change transaction count"

    Write-Host "`n========================================"
    Write-Host "All FinShield API integration tests passed!"
    Write-Host "========================================"
}
finally {
    $client.Dispose()

    if ($null -ne $server) {
        $server.Refresh()

        if (-not $server.HasExited) {
            Stop-Process -Id $server.Id -Force
        }
    }
}