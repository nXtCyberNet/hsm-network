$LogFile = "test_workflow_log.txt"
$ErrorActionPreference = "Continue"

function RunAndLog($cmdString, $scriptBlock) {
    Add-Content $LogFile "========================================"
    Add-Content $LogFile "> $cmdString"
    Add-Content $LogFile "========================================"
    try {
        $output = & $scriptBlock | Out-String
        if ($output.Trim() -ne "") {
            Add-Content $LogFile $output.Trim()
        } else {
            Add-Content $LogFile "(No output / Success)"
        }
    } catch {
        Add-Content $LogFile "ERROR: $_"
    }
    Add-Content $LogFile ""
}

Remove-Item $LogFile -ErrorAction SilentlyContinue
Remove-Item data/chain.test.db -ErrorAction SilentlyContinue

RunAndLog "Build project binaries" { 
    New-Item -ItemType Directory -Force -Path bin | Out-Null
    go build -o bin/server.exe ./cmd/server
    go build -o bin/signer.exe ./cmd/pico-signer
}

# Stop any old processes
Stop-Process -Name "server", "signer" -ErrorAction SilentlyContinue

# Keys for test
$serverPriv = "6fd1a8c6ab51c844a81049229c24144173400cfdc65d2a3a98d9f63c24f523b982ca11f6a15a44f5fc302b6e5f26481440433cf620303a67695fce74290ad40f"
$serverPub = "82ca11f6a15a44f5fc302b6e5f26481440433cf620303a67695fce74290ad40f"
$piPriv = "7c79b671794510b498c51539f1cd5915bf545c53a97c60322a920006c35c81c261bcd2824938f7f996a7c903ea1f65d1e2a67ae67b25bd140d15cbbd6c61777a"
$piPub = "61bcd2824938f7f996a7c903ea1f65d1e2a67ae67b25bd140d15cbbd6c61777a"

$config = @"
server:
  fsp_listen: `":18280`"
  http_listen: `":18290`"
  database_path: `"data/chain.test.db`"
security:
  server_private_key: `"$serverPriv`"
  pico_public_key: `"$piPub`"
runtime:
  max_frame_size: 1048576
  sign_timeout_ms: 15000
"@
$config | Set-Content configs/local.test.yaml

RunAndLog "Start Server (background)" {
    Start-Process -NoNewWindow -FilePath ".\bin\server.exe" -ArgumentList "-config", "configs/local.test.yaml"
    Start-Sleep -Seconds 2
    "Server started on ports 18280/18290"
}

RunAndLog "Start Hardware Signer / Raspberry Pi (background)" {
    Start-Process -NoNewWindow -FilePath ".\bin\signer.exe" -ArgumentList "-addr", "127.0.0.1:18280", "-server-pub", $serverPub, "-private-key", $piPriv, "-node-id", "pi4-01"
    Start-Sleep -Seconds 2
    "Raspberry Pi 4 Signer connected"
}

RunAndLog "Check System Status (API)" {
    Invoke-RestMethod http://127.0.0.1:18290/api/status | ConvertTo-Json -Depth 5
}

RunAndLog "Send Test Events (POST /api/event)" {
    $events = @(
        @{ type = 'test_event'; from = 'automated-tester'; desc = 'Hello from the Pi4 End-to-End Workflow!'; sensor_id = 'test-01' },
        @{ type = 'sensor_data'; from = 'esp32-01'; temp = 22.4; humidity = 45; desc = 'Sensor reading 1' },
        @{ type = 'sensor_data'; from = 'esp32-01'; temp = 22.5; humidity = 46; desc = 'Sensor reading 2' },
        @{ type = 'status_update'; from = 'phone-client'; desc = 'User checked in' }
    )

    foreach ($e in $events) {
        $body = $e | ConvertTo-Json -Compress
        $res = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18290/api/event -Headers @{ 'X-Node-ID' = $e.from } -ContentType 'application/json' -Body $body
        "Sent event type $($e.type) from $($e.from): Block Index $($res.block)"
        Start-Sleep -Milliseconds 500
    }
}

RunAndLog "Verify cryptographic chain (GET /api/verify)" {
    Invoke-RestMethod http://127.0.0.1:18290/api/verify | ConvertTo-Json -Depth 8
}

RunAndLog "Fetch final stored blocks (GET /api/blocks)" {
    Invoke-RestMethod http://127.0.0.1:18290/api/blocks?limit=10 | ConvertTo-Json -Depth 8
}

RunAndLog "Cleanup Background Processes" {
    Stop-Process -Name "server" -ErrorAction SilentlyContinue
    Stop-Process -Name "signer" -ErrorAction SilentlyContinue
    "Test complete, processes stopped"
}
