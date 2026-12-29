[CmdletBinding()]
param(
    [string]$Repo = "arthursyss/winbox-mcp",
    [string]$Tag = "v0.1.0",
    [switch]$Watch
)

$ErrorActionPreference = "Continue"
$owner = ($Repo -split '/')[0]

Write-Host "Checking GitHub authentication..."
$rawLogin = (& gh api user --jq ".login" 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $rawLogin) {
    Write-Host "ERROR: 'gh api user' failed. Authenticate first with 'gh auth login' as '$owner'."
    exit 1
}
$login = ($rawLogin | Out-String).Trim()
if ($login -cne $owner) {
    Write-Host "REFUSED: active 'gh' account is '$login', but target repository owner is '$owner'."
    Write-Host "Refusing to create or push to the wrong namespace. Run 'gh auth login' as '$owner' (or pass -Repo for an account you own), then re-run this script."
    exit 1
}

& gh repo view $Repo --json name *> $null
$repoExists = ($LASTEXITCODE -eq 0)
if (-not $repoExists) {
    Write-Host "Creating public repository $Repo..."
    & gh repo create $Repo --public
    if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: gh repo create failed."; exit 1 }
}

$originUrl = (& git remote get-url origin 2>$null | Out-String).Trim()
if (-not $originUrl) {
    & git remote add origin "https://github.com/$Repo.git"
} elseif ($originUrl -notlike "*$Repo*") {
    & git remote set-url origin "https://github.com/$Repo.git"
}

& git rev-parse -q --verify "refs/tags/$Tag" *> $null
if ($LASTEXITCODE -ne 0) {
    & git tag -a $Tag -m "Release $Tag"
    if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: failed to create tag $Tag."; exit 1 }
}

Write-Host "Pushing main and tag $Tag to $Repo (using gh credential helper)..."
& git -c credential.helper= -c "credential.helper=!gh auth git-credential" push -u origin main
if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: git push main failed (check credentials/permissions)."; exit 1 }
& git -c credential.helper= -c "credential.helper=!gh auth git-credential" push origin $Tag
if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: git push tag $Tag failed."; exit 1 }

Write-Host "Release workflow triggered. Check https://github.com/$Repo/actions"
if ($Watch) {
    Start-Sleep -Seconds 5
    $rawRunId = (& gh run list --repo $Repo --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId' 2>$null)
    $runId = ($rawRunId | Out-String).Trim()
    if ($runId) { & gh run watch $runId --repo $Repo --exit-status }
}
