# itforprof.com by Konstantin Tyutyunnik
# Contract tests: Zabbix template <-> collector <-> agent config <-> README.
# Run under Windows PowerShell 5.1 with Pester 6.2.0 and powershell-yaml 0.4.12:
#   powershell.exe -NoProfile -Command "Invoke-Pester -Path tests -CI"

BeforeAll {
    Import-Module powershell-yaml -RequiredVersion 0.4.12 -ErrorAction Stop
    $root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:CollectorPath = Join-Path $root 'agent\edo-pki.ps1'
    $script:ConfPath = Join-Path $root 'agent\edo-pki-monitor.conf'
    $script:ReadmePath = Join-Path $root 'README.md'
    $script:TemplatePath = Join-Path $root 'template\edo-pki-monitor-by-zabbix-agent-active.yaml'
    . $script:CollectorPath

    $script:Export = ConvertFrom-Yaml ([IO.File]::ReadAllText($script:TemplatePath))
    $script:T = $script:Export.zabbix_export.templates[0]
    $script:Name = $script:T.template
    $script:Rules = @($script:T.discovery_rules)
    $script:Macros = @{}
    foreach ($m in $script:T.macros) { $script:Macros[$m.macro] = $m }
    $script:MasterKey = 'edo.pki["{$PKI.NETWORK}","{$PKI.LOCAL}","{$PKI.STORES}","{$PKI.CONTAINERS}","{$PKI.CRL.URLS}","{$PKI.TSP.URLS}","{$PKI.APPLICABLE}"]'
    $script:CoverageKey = 'edo.pki.crl.coverage["{$PKI.NETWORK}","{$PKI.STORES}","{$PKI.CONTAINERS}","{$PKI.APPLICABLE}","{$PKI.CRL.COVERAGE}"]'
    $script:CoverageGate = '{$PKI.CRL.COVERAGE}=1 and nodata(/' + $script:Name + '/edo.pki.crl.coverage.availability,{$PKI.NODATA})=0 and last(/' + $script:Name + '/edo.pki.crl.coverage.availability)<>3 and last(/' + $script:Name + '/edo.pki.crl.managed["{#URL}"])=1'
    $script:WindowsDependencies = @(
        @{ name = 'Windows: Active checks are not available'; expression = 'min(/Windows by Zabbix agent active/zabbix[host,active_agent,available],{$AGENT.TIMEOUT})=2' }
        @{ name = 'Windows: Zabbix agent is not available'; expression = 'nodata(/Windows by Zabbix agent active/agent.ping,{$AGENT.NODATA_TIMEOUT})=1' }
    )

    function Get-MacroValue([string]$Name) {
        $m = $script:Macros[$Name]
        if ($null -eq $m -or -not $m.ContainsKey('value')) { return '' }
        [string]$m.value
    }

    function ConvertTo-Seconds([string]$Duration) {
        if ($Duration -notmatch '^(\d+)([smhdw]?)$') { throw "not a Zabbix duration: $Duration" }
        $n = [int]$Matches[1]
        switch ($Matches[2]) { 'm' { $n * 60 } 'h' { $n * 3600 } 'd' { $n * 86400 } 'w' { $n * 604800 } default { $n } }
    }

    function Get-AllItems { @($script:T.items) + @($script:Rules | ForEach-Object { $_.item_prototypes }) }
    function Get-AllTriggers {
        foreach ($i in $script:T.items) { if ($i.ContainsKey('triggers')) { $i.triggers } }
        foreach ($r in $script:Rules) { if ($r.ContainsKey('trigger_prototypes')) { $r.trigger_prototypes } }
    }
    $script:DeclaredKeys = @(Get-AllItems | ForEach-Object { $_.key })
    $script:CollectorTrigger = @($script:T.items | Where-Object { $_.key -eq 'edo.pki.error' })[0].triggers[0]
    $script:NetItem = @($script:T.items | Where-Object { $_.key -eq 'edo.pki.net.fail' })[0]
    $script:NetTrigger = if ($script:NetItem) { $script:NetItem.triggers[0] } else { @{ name = 'missing' } }
}

Describe 'Template shape' {
    It 'is a Zabbix 7.0 export with one template, team tags and unique UUIDs' {
        $script:Export.zabbix_export.version | Should -Be '8.0'
        @($script:Export.zabbix_export.templates).Count | Should -Be 1
        $script:Name | Should -Be 'EDO PKI Monitor by Zabbix agent active'
        $tags = @{}; foreach ($tag in $script:T.tags) { $tags[$tag.tag] = $tag.value }
        $tags['class'] | Should -Be 'service'
        $tags['target'] | Should -Be 'edo-pki'
        $tags['vendor'] | Should -Be 'itforprof'
        $uuids = @([regex]::Matches([IO.File]::ReadAllText($script:TemplatePath), '(?m)^\s*-?\s*uuid: (\S+)') | ForEach-Object { $_.Groups[1].Value })
        $uuids | ForEach-Object { $_ | Should -Match '^[0-9a-f]{32}$' }
        @($uuids | Sort-Object -Unique).Count | Should -Be $uuids.Count
    }

    It 'every item has a component tag and no key of Windows by Zabbix agent active is reused' {
        foreach ($i in Get-AllItems) { @($i.tags | Where-Object { $_.tag -eq 'component' }).Count | Should -Be 1 -Because $i.key }
        foreach ($key in 'agent.version', 'agent.variant', 'agent.ping', 'system.localtime', 'zabbix[host,active_agent,available]') { $script:DeclaredKeys | Should -Not -Contain $key }
    }

    It 'names, tags and descriptions use only LLD macros without owner data (R27)' {
        $allowed = @('{#URL}', '{#CA}', '{#AKI}', '{#CERT.ID}', '{#CERT.CA}', '{#CERT.NOTAFTER}')
        $used = @([regex]::Matches([IO.File]::ReadAllText($script:TemplatePath), '\{#[A-Z.]+\}') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        foreach ($u in $used) { $allowed | Should -Contain $u }
    }
}

Describe 'Collector item and agent config' {
    It 'the master item passes the macros in the collector argument order with the timeout and interval macros' {
        $master = @($script:T.items | Where-Object { $_.type -eq 'ZABBIX_ACTIVE' -and $_.key -like 'edo.pki*' })
        $master.Count | Should -Be 2
        $coverage = $master | Where-Object key -eq $script:CoverageKey
        $coverage.timeout | Should -Be '600s'
        $coverage.delay | Should -Be '15m'
        $master = @($master | Where-Object key -eq $script:MasterKey)
        $master[0].key | Should -Be $script:MasterKey
        $master[0].value_type | Should -Be 'TEXT'
        $master[0].timeout | Should -Be '{$PKI.TIMEOUT}'
        $master[0].delay | Should -Be '{$PKI.INTERVAL}'
        foreach ($i in @(Get-AllItems | Where-Object { $_.type -eq 'DEPENDENT' })) {
            $key = if ($i.key -like 'edo.pki.crl.coverage.*') { $script:CoverageKey } else { $script:MasterKey }
            $i.master_item.key | Should -Be $key -Because $i.key
        }
        foreach ($r in $script:Rules) { $r.master_item.key | Should -Be $script:MasterKey -Because $r.key }
    }

    It 'UserParameter passes seven quoted arguments; install advice is a service restart' {
        $lines = @(Get-Content $script:ConfPath | Where-Object { $_ -match '^UserParameter=' })
        $lines.Count | Should -Be 2
        $lines[0] | Should -Match '^UserParameter=edo\.pki\[\*\],'
        foreach ($n in 1..7) { $lines[0] | Should -Match ([regex]::Escape("""`$$n""")) }
        $lines[1] | Should -Match '^UserParameter=edo\.pki\.crl\.coverage\[\*\],'
        $lines[1] | Should -Match ([regex]::Escape('"$1" "0" "$2" "$3" "" "" "$4" "coverage" "$5"') + '$')
        [IO.File]::ReadAllText($script:ConfPath) | Should -Match 'Restart-Service'
    }

    It 'the script path is the same in the config, the md5sum item and README' {
        $line = @(Get-Content $script:ConfPath | Where-Object { $_ -match '^UserParameter=' })[0]
        $path = [regex]::Match($line, '-File "([^"]+)"').Groups[1].Value
        $path | Should -Be 'C:\Program Files\Zabbix Agent 2\scripts\edo-pki.ps1'
        $script:DeclaredKeys | Should -Contain ('vfs.file.md5sum["' + $path + '"]')
        [IO.File]::ReadAllText($script:ReadmePath) | Should -Match ([regex]::Escape($path))
    }

    It '{$PKI.SCRIPT.MD5} is the MD5 of agent/edo-pki.ps1 as deployed (BOM, CRLF)' {
        $text = [IO.File]::ReadAllText($script:CollectorPath) -replace "`r?`n", "`r`n"
        $bytes = [byte[]](0xEF, 0xBB, 0xBF) + (New-Object Text.UTF8Encoding($false)).GetBytes($text)
        $md5 = [BitConverter]::ToString([Security.Cryptography.MD5]::Create().ComputeHash($bytes)).Replace('-', '').ToLower()
        Get-MacroValue '{$PKI.SCRIPT.MD5}' | Should -Be $md5
    }
}

Describe 'Discovery rules and item prototypes' {
    It 'every rule is dependent, reads a list of the output contract and keeps lost objects 7 days, disabled at once' {
        foreach ($r in $script:Rules) {
            $r.type | Should -Be 'DEPENDENT'
            $list = $r.preprocessing[0].parameters[0] -replace '^\$\.', ''
            $script:PkiContract.Keys | Should -Contain $list -Because $r.key
            $r.lifetime | Should -Be '7d'
            $r.enabled_lifetime_type | Should -Be 'DISABLE_IMMEDIATELY'
            foreach ($p in $r.lld_macro_paths) { $script:PkiContract[$list] | Should -Contain ($p.path -replace '^\$\.', '') -Because "$($r.key) $($p.lld_macro)" }
        }
    }

    It 'every prototype filters its own list by an LLD macro and reads a field of that list' {
        foreach ($r in $script:Rules) {
            $list = $r.preprocessing[0].parameters[0] -replace '^\$\.', ''
            $macroField = @{}; foreach ($p in $r.lld_macro_paths) { $macroField[$p.lld_macro] = $p.path -replace '^\$\.', '' }
            foreach ($i in $r.item_prototypes) {
                $jp = $i.preprocessing[0].parameters[0]
                $m = [regex]::Match($jp, "^\$\.([a-z]+)\[\?\(@\.([a-z_]+)=='(\{#[A-Z.]+\})'\)\]\.([a-z_]+)\.first\(\)$")
                $m.Success | Should -BeTrue -Because $jp
                $m.Groups[1].Value | Should -Be $list
                $macroField[$m.Groups[3].Value] | Should -Be $m.Groups[2].Value -Because $jp
                $script:PkiContract[$list] | Should -Contain $m.Groups[4].Value -Because $jp
                if ($i.key -like 'edo.pki.crl.managed*') {
                    $i.preprocessing[0].error_handler | Should -Be 'CUSTOM_VALUE'
                    $i.preprocessing[0].error_handler_params | Should -Be '0' -Because 'an old collector must keep URL events enabled'
                } else { $i.preprocessing[0].error_handler | Should -Be 'DISCARD_VALUE' }
            }
        }
    }

    It 'host items read existing top-level fields' {
        foreach ($i in @($script:T.items | Where-Object { $_.type -eq 'DEPENDENT' -and $_.preprocessing[0].type -eq 'JSONPATH' })) {
            $field = $i.preprocessing[0].parameters[0] -replace '^\$\.', ''
            if ($i.master_item.key -eq $script:CoverageKey) {
                @('availability','redundancy','diagnostic') | Should -Contain $field -Because $i.key
                $i.preprocessing[0].error_handler | Should -Be 'CUSTOM_VALUE'
                if ($field -ne 'diagnostic') { $i.preprocessing[0].error_handler_params | Should -Be '2' }
            } else { $script:PkiContract.result | Should -Contain $field -Because $i.key }
        }
    }

    It 'projects bounded diagnostics and keeps applicability ownership explicit' {
        $diagnostic = @($script:T.items | Where-Object { $_.key -eq 'edo.pki.diagnostic' })[0]
        $diagnostic.value_type | Should -Be 'CHAR'
        $diagnostic.preprocessing[0].parameters[0] | Should -Be '$.diagnostic'
        $script:PkiContract.result | Should -Contain 'diagnostic'
        $objects = @($script:T.items | Where-Object { $_.key -eq 'edo.pki.objects' })[0]
        @($objects.triggers | Where-Object { $_.expression -match '\{\$PKI\.APPLICABLE\}<>0' }).Count | Should -Be 1
        @($objects.triggers | Where-Object { $_.expression -match '\{\$PKI\.APPLICABLE\}=0' }).Count | Should -Be 1
        foreach ($r in $script:Rules | Where-Object { $_.key -in 'edo.pki.crl.discovery','edo.pki.aia.discovery','edo.pki.ocsp.discovery','edo.pki.tsp.discovery','edo.pki.local.discovery' }) {
            @($r.item_prototypes | Where-Object { $_.key -match '\.reason\[' }).Count | Should -Be 1 -Because $r.key
            @($r.item_prototypes | Where-Object { $_.key -match '\.reason\[' } | Where-Object { $_.preprocessing[0].parameters[0] -match '\.diagnostic\.first\(\)' }).Count | Should -Be 1 -Because "$($r.key) projects action/evidence"
        }
        # {ITEM.LASTVALUE<N>} counts item functions of the expression in order, repeats included: in
        # min(state) and max(state) and last(reason) the reason is 3, not 2 (2 showed the state, 21.09.2026).
        $reasonTriggers = 0; $atStart = 0
        foreach ($t in Get-AllTriggers) {
            $functions = @([regex]::Matches($t.expression, '\w+\(/[^/]+/([a-z0-9_.]+)') | ForEach-Object { $_.Groups[1].Value })
            $reason = [array]::FindIndex([string[]]$functions, [Predicate[string]] { param($k) $k -match '\.reason$' }) + 1
            # A valid list that expires has no failure reason to show: its opdata is the share of the period left.
            if ($reason -eq 0 -or $t.expression -match 'local\.state\["\{#AKI\}"\]\)=0') { continue }
            $reasonTriggers++
            # A task is created 20 minutes later: by then the last reason of a short failure is empty.
            if ($t.priority -eq 'AVERAGE' -and $t.expression -notmatch 'local\.state') {
                $atStart++
                $functions[0] | Should -Match '\.state$' -Because $t.name
                $t.opdata | Should -Be "Последняя проверка: {ITEM.LASTVALUE1}{{ITEM.LASTVALUE$reason}.regsub(`"^(.+?)\. Что делать`", `" — \1`")}. При начале: {{ITEM.VALUE$reason}.regsub(`"(.*)`", \1)}" -Because $t.name
            }
            else { $t.opdata | Should -Match "\{ITEM\.LASTVALUE$reason\}" -Because "$($t.name): the reason is item $reason of the expression" }
        }
        $reasonTriggers | Should -Be 24
        $atStart | Should -Be 18
    }

    It 'text values in operational data are shown whole: the frontend cuts a bare {ITEM.LASTVALUE} of text to 20 characters' {
        # formatHistoryValue() trims non-numeric values unless a macro function is applied (Zabbix 7.0 frontend,
        # measured 21.09.2026: "Список отзыва УЦ не ..."); notifications resolved by the server are not cut.
        $types = @{}; foreach ($i in Get-AllItems) { $types[$i.key] = [string]$i['value_type'] }
        $wrapped = 0
        foreach ($t in Get-AllTriggers) {
            $functions = @([regex]::Matches($t.expression, '\w+\(/[^/]+/([a-z0-9_.]+(?:\[[^\]]*\])?)') | ForEach-Object { $_.Groups[1].Value })
            foreach ($m in [regex]::Matches([string]$t.opdata, '(?<!\{)\{ITEM\.(?:LAST)?VALUE(\d)\}')) {
                $types[$functions[[int]$m.Groups[1].Value - 1]] | Should -Not -BeIn @('CHAR', 'TEXT', 'LOG') -Because "$($t.name): $($m.Value) is text and must be wrapped"
            }
            $wrapped += [regex]::Matches([string]$t.opdata, '\{\{ITEM\.(?:LAST)?VALUE\d\}\.regsub\("\(\.\*\)", \\1\)\}').Count
        }
        $wrapped | Should -BeGreaterThan 20
    }

    It 'value maps name every state exactly as the collector does' {
        $pairs = @{ 'EDO PKI state' = $script:PkiStateNames; 'EDO PKI certificate status' = $script:PkiCertStatusNames; 'EDO PKI local CRL' = $script:PkiLocalStateNames }
        foreach ($name in $pairs.Keys) {
            $map = @($script:T.valuemaps | Where-Object { $_.name -eq $name })[0]
            @($map.mappings | ForEach-Object { '{0}={1}' -f $_.value, $_.newvalue } | Sort-Object) | Should -Be @($pairs[$name].GetEnumerator() | ForEach-Object { '{0}={1}' -f $_.Key, $_.Value } | Sort-Object)
        }
    }

    It 'optional TSP numbers discard null instead of turning the item unsupported' {
        # Without a granted stamp the collector sends skew_s and key_days as null; a FLOAT item refuses "null".
        foreach ($key in 'edo.pki.tsp.skew["{#URL}"]', 'edo.pki.tsp.key_days["{#URL}"]') {
            $i = @(Get-AllItems | Where-Object { $_.key -eq $key })[0]
            $step = @($i.preprocessing | Where-Object { $_.type -eq 'MATCHES_REGEX' })
            $step.Count | Should -Be 1 -Because $key
            $step[0].error_handler | Should -Be 'DISCARD_VALUE' -Because $key
            'null' | Should -Not -Match $step[0].parameters[0]
            foreach ($v in '12', '-0.4', '368') { $v | Should -Match $step[0].parameters[0] -Because "$key $v" }
        }
    }

    It 'values that may be -1 are FLOAT' {
        foreach ($i in Get-AllItems) {
            if ($i.key -match '\.(ms|hours_left|pct_left|skew|key_days|status|clock_skew)(\[|$)') { $i.value_type | Should -Be 'FLOAT' -Because $i.key }
        }
    }
}

Describe 'Macros' {
    It 'every referenced macro is declared, every declared one is used and described' {
        $text = [IO.File]::ReadAllText($script:TemplatePath)
        $body = $text.Substring(0, $text.IndexOf('      macros:'))
        foreach ($d in $script:WindowsDependencies) { $body = $body.Replace($d.expression, '') }
        $used = @([regex]::Matches($body, '\{\$[A-Z0-9_.]+(?::[^}]*)?\}') | ForEach-Object { $_.Value -replace ':.*\}$', '}' } | Sort-Object -Unique)
        $declared = @($script:T.macros | ForEach-Object { $_.macro -replace ':.*\}$', '}' } | Sort-Object -Unique)
        $used | Should -Be $declared
        foreach ($m in $script:T.macros) { $m.description | Should -Not -BeNullOrEmpty -Because $m.macro }
    }

    It 'nodata outlasts two intervals and the stock agent nodata; the item timeout covers the pass deadline' {
        (ConvertTo-Seconds (Get-MacroValue '{$PKI.NODATA}')) | Should -BeGreaterThan (2 * (ConvertTo-Seconds (Get-MacroValue '{$PKI.INTERVAL}')))
        (ConvertTo-Seconds (Get-MacroValue '{$PKI.NODATA}')) | Should -BeGreaterThan (30 * 60)
        (ConvertTo-Seconds (Get-MacroValue '{$PKI.TIMEOUT}')) | Should -BeGreaterOrEqual ($script:PkiBudget.PassMs / 1000 + 25)
    }

    It 'default exclusions: the FNS internal name and the VTB NUC OCSP responder, nothing else of those CAs' {
        $m = @($script:T.macros | Where-Object { $_.macro -like '{$PKI.ALERT:regex:*' })
        $m.Count | Should -Be 3
        foreach ($x in $m) { $x.value | Should -Be '0' -Because $x.macro }
        $patterns = @($m | ForEach-Object { [regex]::Match($_.macro, 'regex:"(.+)"\}$').Groups[1].Value })
        $excluded = { param($url) @($patterns | Where-Object { $url -match $_ }).Count -gt 0 }
        foreach ($url in 'http://c0000-app005/cdp/23f0da4a5de30c96e91f976a3e641689a1f8553c.crl', 'http://c0000-app005/crt/ca_fns_russia_2024_01.crt', 'http://ca.vtb.ru/nuc/ocsp.srf', 'http://rostelecom.ru/cdp/guc2022.crl') {
            & $excluded $url | Should -BeTrue -Because $url
        }
        # Public addresses of the same CAs that answer stay alerting.
        foreach ($url in 'http://pki.tax.gov.ru/cdp/23f0da4a5de30c96e91f976a3e641689a1f8553c.crl', 'http://cdp.tax.gov.ru/cdp/23f0da4a5de30c96e91f976a3e641689a1f8553c.crl', 'http://pki.tax.gov.ru/ocsp02/ocsp.srf',
            'http://ca.vtb.ru/cdp/nuc/vtbn_2024.crl', 'http://pki1.vtb.ru/cdp/nuc/vtbn_2024.crl', 'http://ca.vtb.ru/aia/nuc/vtbn_2024.cer', 'http://pki1.vtb.ru/aia/nuc/vtbn_2024.cer', 'http://ca.vtb.ru/auc/ocsp.srf') {
            & $excluded $url | Should -BeFalse -Because $url
        }
    }

    It 'default arguments pass the collector argument check' {
        $argv = @('{$PKI.NETWORK}', '{$PKI.LOCAL}', '{$PKI.STORES}', '{$PKI.CONTAINERS}', '{$PKI.CRL.URLS}', '{$PKI.TSP.URLS}', '{$PKI.APPLICABLE}') | ForEach-Object { Get-MacroValue $_ }
        (Test-PkiArgs $argv).Error | Should -BeNullOrEmpty
        @((Test-PkiArgs $argv).TspUrls).Count | Should -Be 3
    }

    It 'the failure period is a Zabbix count and no macro sits inside a function count' {
        Get-MacroValue '{$PKI.FAIL.PERIOD}' | Should -Match '^#\d+$'
        foreach ($t in Get-AllTriggers) { $t.expression | Should -Not -Match '#\{\$' -Because $t.name }
    }
}

Describe 'Triggers' {
    It 'every trigger has event name, operational data, manual close, a scope tag and "Что делать"; Warning is dashboard-only' {
        foreach ($t in Get-AllTriggers) {
            $t.event_name | Should -Not -BeNullOrEmpty -Because $t.name
            $t.opdata | Should -Not -BeNullOrEmpty -Because $t.name
            $t.manual_close | Should -Be 'YES' -Because $t.name
            $t.description | Should -Match 'Что делать' -Because $t.name
            @($t.tags | Where-Object { $_.tag -eq 'scope' }).Count | Should -Be 1 -Because $t.name
            if ($t.priority -eq 'WARNING') { $t.description | Should -Match '^Только для дашборда' -Because $t.name }
        }
    }

    It 'expressions use only this template and its own keys' {
        foreach ($t in Get-AllTriggers) {
            $text = $t.expression; if ($t.ContainsKey('recovery_expression')) { $text += ' ' + $t.recovery_expression }
            $keys = @([regex]::Matches($text,'/([^/]+)/([a-z0-9_.]+(?:\[[^\]]*\])?)') | ForEach-Object { $_.Groups[1].Value | Should -Be $script:Name -Because $t.name; $_.Groups[2].Value })
            $keys.Count | Should -BeGreaterThan 0
            foreach ($k in $keys) { $script:DeclaredKeys | Should -Contain $k -Because $t.name }
        }
    }

    It 'severities: no High or Disaster, Warning for expiring list and key and for a partly dead node, Info for explicit opt-out' {
        $all = @(Get-AllTriggers)
        @($all | Where-Object { $_.priority -in 'HIGH', 'DISASTER' }).Count | Should -Be 0
        @($all | Where-Object { $_.priority -eq 'WARNING' }).Count | Should -Be 7
        @($all | Where-Object { $_.priority -eq 'INFO' }).Count | Should -Be 1
    }

    It 'address problems partition the failed period: one class, or mixed failures; at most one is open (measured on the server)' {
        $classes = [ordered]@{ network = @(10, 29); http = @(30, 39); content = @(40, 49); service = @(50, 89) }
        $expected = [ordered]@{ crl = @('network', 'http', 'content', 'mixed'); aia = @('network', 'http', 'content', 'mixed'); ocsp = @('network', 'http', 'content', 'service', 'mixed'); tsp = @('network', 'http', 'content', 'service', 'mixed') }
        # States each list can report (collector): every one of them in 10..89 falls into exactly one class of that list.
        $emitted = @{ crl = @(10, 20, 22, 23, 24, 30, 40, 41, 42, 43, 44); aia = @(10, 20, 22, 23, 24, 30, 40, 42, 43); ocsp = @(10, 20, 22, 23, 24, 30, 40, 50, 51); tsp = @(10, 20, 22, 23, 24, 30, 40, 50, 51) }
        foreach ($s in $script:PkiStateNames.Keys | ForEach-Object { [int]$_ } | Where-Object { $_ -ge 10 -and $_ -lt 90 }) {
            @($classes.Values | Where-Object { $s -ge $_[0] -and $s -le $_[1] }).Count | Should -Be 1 -Because "state $s"
        }
        foreach ($list in $expected.Keys) {
            $rule = @($script:Rules | Where-Object { $_.key -eq "edo.pki.$list.discovery" })[0]
            $state = @($rule.trigger_prototypes | Where-Object { $_.expression -match "edo\.pki\.$list\.state" -and $_.priority -eq 'AVERAGE' })
            @($state | ForEach-Object { @($_.tags | Where-Object { $_.tag -eq 'failure' })[0].value }) | Should -Be $expected[$list] -Because $list
            $own = @($expected[$list] | Where-Object { $_ -ne 'mixed' })
            foreach ($s in $emitted[$list]) { @($own | Where-Object { $s -ge $classes[$_][0] -and $s -le $classes[$_][1] }).Count | Should -Be 1 -Because "$list state $s" }
            $k = "/$($script:Name)/edo.pki.$list.state[`"{#URL}`"]"
            $period = '{$PKI.FAIL.PERIOD}'
            $inClass = @($own | ForEach-Object { "min($k,$period)>=$($classes[$_][0]) and max($k,$period)<=$($classes[$_][1])" })
            foreach ($tr in $state) {
                $cls = @($tr.tags | Where-Object { $_.tag -eq 'failure' })[0].value
                # A local copy: writing the stripped expression back into the parsed template hid dependencies that no
                # longer matched their target from the dependency test below, and the template stopped importing.
                $netGate = " and last(/$($script:Name)/edo.pki.net.fail)<{`$PKI.NET.FAIL.MAX}"
                if ($cls -eq 'network') { $tr.expression | Should -BeLike "*$netGate" -Because $tr.name }
                $plainExpression = $tr.expression.Replace($netGate, '') -replace ' and \(last\(/[^)]*reason\["\{#URL\}"\]\)<>"" or last\(/[^)]*reason\["\{#URL\}"\]\)=""\)', ''
                $recovery = $tr.recovery_expression
                if ($list -eq 'crl') {
                    $gate = " and not ($($script:CoverageGate))"
                    $plainExpression.EndsWith($gate) | Should -BeTrue
                    $plainExpression = $plainExpression.Replace($gate, '')
                    $recovery.EndsWith(" or ($($script:CoverageGate))") | Should -BeTrue
                    $recovery = $recovery.Replace(" or ($($script:CoverageGate))", '')
                }
                $tr.recovery_mode | Should -Be 'RECOVERY_EXPRESSION' -Because $tr.name
                if ($cls -eq 'mixed') {
                    $plainExpression | Should -Be ("min($k,$period)>=10 and max($k,$period)<90 and {`$PKI.ALERT:`"{#URL}`"}=1" + (($inClass | ForEach-Object { " and not ($_)" }) -join '')) -Because $tr.name
                    $recovery | Should -Be ("max($k,$period)<10 or {`$PKI.ALERT:`"{#URL}`"}=0" + (($inClass | ForEach-Object { " or ($_)" }) -join '')) -Because $tr.name
                    @($tr.dependencies).Count | Should -Be 1 -Because 'a dependency on the class triggers froze the mixed problem open (measured 17.09.2026)'
                    continue
                }
                $lo = $classes[$cls][0]; $hi = $classes[$cls][1]
                $plainExpression | Should -Be "min($k,$period)>=$lo and max($k,$period)<=$hi and {`$PKI.ALERT:`"{#URL}`"}=1" -Because $tr.name
                $recovery | Should -Be "max($k,$period)<10 or {`$PKI.ALERT:`"{#URL}`"}=0 or (min($k,$period)>=10 and max($k,$period)<90 and not (min($k,$period)>=$lo and max($k,$period)<=$hi))" -Because $tr.name
            }
        }
    }

    It 'every address list has one partly-dead-node Warning: all of the period in state 2 opens it, none closes it' {
        foreach ($list in 'crl', 'aia', 'ocsp', 'tsp') {
            $rule = @($script:Rules | Where-Object { $_.key -eq "edo.pki.$list.discovery" })[0]
            $t = @($rule.trigger_prototypes | Where-Object { $_.priority -eq 'WARNING' -and $_.expression -match "edo\.pki\.$list\.state" })
            $t.Count | Should -Be 1 -Because $list
            $k = "/$($script:Name)/edo.pki.$list.state[""{#URL}""]"
            $t[0].expression.StartsWith("count($k,{`$PKI.FAIL.PERIOD},""ne"",2)=0 and {`$PKI.ALERT:""{#URL}""}=1 and ") | Should -BeTrue -Because $list
            $t[0].recovery_expression | Should -Be "count($k,{`$PKI.FAIL.PERIOD},""eq"",2)=0 or {`$PKI.ALERT:""{#URL}""}=0" -Because $list
        }
    }

    It 'the clock problem closes when no stamp arrives for {$PKI.NODATA}' {
        $t = @($script:T.items | Where-Object { $_.key -eq 'edo.pki.clock_skew' })[0].triggers[0]
        $t.expression | Should -Be "abs(last(/$($script:Name)/edo.pki.clock_skew))>{`$PKI.CLOCK.MAX} and nodata(/$($script:Name)/edo.pki.clock_skew,{`$PKI.NODATA})=0"
    }

    It 'a certificate status that was not checked (-1) does not close REVOKED or UNKNOWN' {
        $cert = "/$($script:Name)/edo.pki.cert.status[`"{#CERT.ID}`"]"
        $rule = @($script:Rules | Where-Object { $_.key -eq 'edo.pki.cert.discovery' })[0]
        $revoked = @($rule.trigger_prototypes | Where-Object { $_.expression -eq "last($cert)=1" })[0]
        $revoked.recovery_mode | Should -Be 'RECOVERY_EXPRESSION'
        $revoked.recovery_expression | Should -Be "last($cert)=0 or last($cert)=2"
        $unknown = @($rule.trigger_prototypes | Where-Object { $_.expression.StartsWith("min($cert,") })[0]
        $unknown.recovery_mode | Should -Be 'RECOVERY_EXPRESSION'
        $unknown.recovery_expression | Should -Be "last($cert)=0 or last($cert)=1"
    }

    It 'the collector trigger depends on both stock agent triggers; every other trigger depends on it or on siblings of its own rule' {
        @($script:CollectorTrigger.dependencies).Count | Should -Be 2
        foreach ($d in $script:WindowsDependencies) { @($script:CollectorTrigger.dependencies | Where-Object { $_.name -eq $d.name -and $_.expression -eq $d.expression }).Count | Should -Be 1 }
        $all = @(Get-AllTriggers)
        foreach ($t in $all) {
            if (@($t.tags | Where-Object { $_.tag -eq 'failure' -and $_.value -in 'coverage','redundancy','verification' }).Count) {
                @($t.dependencies).Count | Should -Be 2
                foreach ($d in $script:WindowsDependencies) { @($t.dependencies | Where-Object { $_.name -eq $d.name -and $_.expression -eq $d.expression }).Count | Should -Be 1 }
                continue
            }
            if ($t.name -eq $script:CollectorTrigger.name -or $t.name -like '*версия скрипта*') { continue }
            @($t.dependencies).Count | Should -BeGreaterThan 0 -Because $t.name
            # Zabbix 7.0.30 keeps a prototype dependency on discovered triggers only within one LLD rule (measured 17.09.2026).
            $rule = @($script:Rules | Where-Object { $_.ContainsKey('trigger_prototypes') -and @($_.trigger_prototypes | Where-Object { $_.name -eq $t.name }).Count })
            foreach ($dep in $t.dependencies) {
                $target = @($all | Where-Object { $_.name -eq $dep.name -and $_.expression -eq $dep.expression -and [string]$_['recovery_expression'] -eq [string]$dep['recovery_expression'] })
                $target.Count | Should -Be 1 -Because "$($t.name) -> $($dep.name)"
                if ($dep.name -ne $script:CollectorTrigger.name -and $dep.name -ne $script:NetTrigger.name) {
                    $rule.Count | Should -Be 1 -Because "$($t.name) depends on a prototype"
                    @($rule[0].trigger_prototypes | Where-Object { $_.name -eq $dep.name }).Count | Should -Be 1 -Because "$($t.name) -> $($dep.name) must be in the same rule"
                }
            }
        }
        $keyDays = @(Get-AllTriggers | Where-Object { $_.expression -match 'tsp\.key_days' })[0]
        # With alerts off the address may never answer: 0 and unknown is 0, so the trigger stays OK instead of unknown.
        $keyDays.expression | Should -Match ([regex]::Escape(' and {$PKI.ALERT:"{#URL}"}=1') + '$')
        @($keyDays.dependencies | ForEach-Object name | Sort-Object) | Should -Be @(@(Get-AllTriggers | Where-Object { $_.expression -match 'tsp\.state' -and $_.priority -eq 'AVERAGE' } | ForEach-Object name) | Sort-Object) -Because 'an expiring key is not news while the service fails'
    }
}

Describe 'Host network share' {
    It 'one host problem replaces per-address network problems: the share item, its trigger and the dependencies' {
        $script:NetItem | Should -Not -BeNullOrEmpty
        $script:NetItem.type | Should -Be 'DEPENDENT'
        $script:NetItem.master_item.key | Should -Be $script:MasterKey
        $script:NetItem.value_type | Should -Be 'FLOAT'
        $script:NetItem.preprocessing[0].type | Should -Be 'JAVASCRIPT'
        $script:NetItem.preprocessing[0].error_handler | Should -Be 'DISCARD_VALUE'
        $net = "/$($script:Name)/edo.pki.net.fail"
        # The parent fires on one pass, the children need {$PKI.FAIL.PERIOD}: the parent is open first when the share jumps.
        # <>"нет" waits for the node list of the same pass; {ITEM.VALUE2} shows it.
        $script:NetTrigger.expression | Should -Be "last($net)>={`$PKI.NET.FAIL.MAX} and last(/$($script:Name)/edo.pki.net.nodes)<>`"нет`""
        $script:NetTrigger.opdata | Should -Be 'При начале не отвечали {ITEM.VALUE1} адресов: {{ITEM.VALUE2}.regsub("(.*)", \1)}. Сейчас {ITEM.LASTVALUE1}: {{ITEM.LASTVALUE2}.regsub("(.*)", \1)}'
        $script:NetTrigger.recovery_mode | Should -Be 'RECOVERY_EXPRESSION'
        $script:NetTrigger.recovery_expression | Should -Be "max($net,{`$PKI.FAIL.PERIOD})<{`$PKI.NET.FAIL.MAX}"
        @($script:NetTrigger.dependencies | ForEach-Object name) | Should -Be @($script:CollectorTrigger.name)
        $children = @(Get-AllTriggers | Where-Object { $_.name -ne $script:NetTrigger.name -and @($_.tags | Where-Object { $_.tag -eq 'failure' -and $_.value -eq 'network' }).Count })
        $children.Count | Should -Be 4
        $children += @(Get-AllTriggers | Where-Object { $_.expression -match 'edo\.pki\.deadline' })
        Get-MacroValue '{$PKI.NET.FAIL.MAX}' | Should -Be '80'
        @(Get-AllTriggers | Where-Object { @($_.dependencies | Where-Object { $_.name -eq $script:NetTrigger.name }).Count }).Count | Should -Be $children.Count -Because 'problems of another kind must not wait for the host problem'
        foreach ($c in $children) {
            $c.expression | Should -BeLike "*and last($net)<{`$PKI.NET.FAIL.MAX}" -Because "$($c.name): no race with the parent on one collector result"
            @($c.dependencies | Where-Object { $_.name -eq $script:NetTrigger.name -and $_.expression -eq $script:NetTrigger.expression -and $_.recovery_expression -eq $script:NetTrigger.recovery_expression }).Count | Should -Be 1 -Because $c.name
        }
    }

    It 'the share counts checked addresses only and discards a failed pass' {
        $node = Get-Command node -ErrorAction SilentlyContinue
        if (-not $node) { Set-ItResult -Skipped -Because 'node is not installed'; return }
        $js = Join-Path $TestDrive 'share.js'
        Set-Content -Path $js -Encoding UTF8 -Value ("function share(value) {`n" + $script:NetItem.preprocessing[0].parameters[0] + "`n}`n" + @'
var out = [];
JSON.parse(process.argv[2]).forEach(function (v) { try { out.push(share(JSON.stringify(v))); } catch (e) { out.push('throw'); } });
console.log(JSON.stringify(out));
'@)
        function row($state, $ca = 'a', $path = 'x') { @{ url = "http://$ca.example/$path"; state = $state } }
        $cases = @(
            @{ crl = @((row 10 a), (row 20 b)); aia = @(); ocsp = @(); tsp = @((row 10 c)) }                        # all failed: 100
            @{ crl = @((row 10 a), (row 20 b)); aia = @(); ocsp = @(); tsp = @() }                                  # 2 nodes: 0
            @{ crl = @((row 10 a 1), (row 10 a 2)); aia = @((row 20 a 3)); ocsp = @(); tsp = @() }                  # one CA down, one node: 0
            @{ crl = @((row 10 a), (row 0 b), (row 0 c), (row 30 d)); aia = @(); ocsp = @(); tsp = @() }            # 1 of 4: 25
            @{ crl = @((row 20 a), (row 20 b), (row 20 c)); aia = @((row 90 d), (row 90 e)); ocsp = @((row 90 f)); tsp = @() } # deadline rows ignored: 100
            @{ crl = @(@{ url = 'http://c0000-app005/cdp/a.crl'; state = 10 }, (row 0 a), (row 0 b), (row 0 c)); aia = @(@{ url = 'http://c0000-app005/aia/a.crt'; state = 10 }); ocsp = @(); tsp = @() } # FNS internal name ignored: 0
            @{ error = 'collector failed' }                                                                         # discarded
            @{ crl = @((row 10 a), (row 10 b), (row 10 c)); aia = @(); ocsp = @() }                                 # a list is missing: discarded
        )
        $out = & $node.Source $js (ConvertTo-Json -InputObject $cases -Depth 5 -Compress) | ConvertFrom-Json
        @($out | ForEach-Object { [string]$_ }) | Should -Be @('100', '0', '0', '25', '100', '0', 'throw', 'throw')
    }

    It 'the node list names failed nodes once, fits a CHAR item and discards a failed pass' {
        $node = Get-Command node -ErrorAction SilentlyContinue
        if (-not $node) { Set-ItResult -Skipped -Because 'node is not installed'; return }
        $item = @($script:T.items | Where-Object { $_.key -eq 'edo.pki.net.nodes' })[0]
        $item.master_item.key | Should -Be $script:MasterKey
        $item.value_type | Should -Be 'CHAR'
        $js = Join-Path $TestDrive 'nodes.js'
        Set-Content -Path $js -Encoding UTF8 -Value ("function nodes(value) {`n" + $item.preprocessing[0].parameters[0] + "`n}`n" + @'
function row(state, host, path) { return { url: 'http://' + host + '/' + (path || 'x'), state: state }; }
function run(crl, tsp) { try { return nodes(JSON.stringify({ crl: crl, aia: [], ocsp: [], tsp: tsp || [] })); } catch (e) { return 'throw'; } }
var many = []; for (var i = 10; i < 40; i++) many.push(row(20, 'node' + i + '.example'));
var long = run(many, [row(90, 'z.example')]), shown = long.split(' и ещё ')[0].split(', ').length;
console.log([
    run([row(10, 'a.example', 1), row(29, 'a.example', 2), row(9, 'b.example'), row(30, 'c.example')], [row(20, 'd.example')]) === 'a.example, d.example',
    run([row(0, 'a.example'), row(10, 'c0000-app005')]) === 'нет',
    run([row(10, 'a.example'), row(90, 'b.example')], [row(90, 'c.example')]) === 'a.example; не проверено адресов: 2',
    long.length <= 250 && long.indexOf(' и ещё ' + (30 - shown) + '; не проверено адресов: 1') > 0,
    run(null) === 'throw'
].join());
'@)
        & $node.Source $js | Should -Be 'true,true,true,true,true'
    }
}

Describe 'README agrees with the template and the collector' {
    It 'describes every macro and every state name' {
        $readme = [IO.File]::ReadAllText($script:ReadmePath)
        foreach ($m in $script:T.macros) { $readme | Should -Match ([regex]::Escape($m.macro)) -Because $m.macro }
        foreach ($s in $script:PkiStateNames.GetEnumerator()) { $readme | Should -Match "\b$($s.Key)\b.*$($s.Value)" -Because "state $($s.Key)" }
    }
}

Describe 'Manual mode defaults equal the template' {
    It '<key> equals <macro>' -ForEach @(
        @{ key = 'Network'; macro = '{$PKI.NETWORK}' }
        @{ key = 'Local'; macro = '{$PKI.LOCAL}' }
        @{ key = 'Stores'; macro = '{$PKI.STORES}' }
        @{ key = 'Containers'; macro = '{$PKI.CONTAINERS}' }
        @{ key = 'CrlUrls'; macro = '{$PKI.CRL.URLS}' }
        @{ key = 'TspUrls'; macro = '{$PKI.TSP.URLS}' }
        @{ key = 'ClockMax'; macro = '{$PKI.CLOCK.MAX}' }
        @{ key = 'TspKeyDays'; macro = '{$PKI.TSP.KEY.DAYS}' }
        @{ key = 'LocalWarnPct'; macro = '{$PKI.LOCAL.WARN.PCT}' }
    ) {
        [string]$script:PkiManualDefaults[$key] | Should -BeExactly (Get-MacroValue $macro)
    }

    It 'muted addresses are exactly the {$PKI.ALERT:regex:...} = 0 contexts' {
        $fromTemplate = @($script:T.macros | Where-Object { $_.macro -like '{$PKI.ALERT:regex:*' -and [string]$_.value -eq '0' } | ForEach-Object { $_.macro -replace '^\{\$PKI\.ALERT:regex:"(.*)"\}$', '$1' } | Sort-Object)
        # The template may carry operational address mutes that do not alter manual diagnostics.
        @($fromTemplate | Where-Object { $_ -ne '^http://rostelecom\.ru/cdp/guc2022\.crl$' } | Sort-Object) | Should -Be @($script:PkiManualDefaults.Muted | Sort-Object)
    }
}
