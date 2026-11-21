<#
.SYNOPSIS
    EDO PKI Monitor collector: CRL, OCSP, CA certificates by AIA, time-stamping services and local CRLs
    for the certificates of this host, one ASCII JSON object on stdout.

.DESCRIPTION
    Run by Zabbix agent2 through UserParameter edo.pki[network,local,stores,containers,crl_urls,tsp_urls,applicable].
    Always prints exactly one JSON object and exits with code 0; nothing is ever written to stderr:
    agent2 glues stderr into the item value.

.NOTES
    itforprof.com by Konstantin Tyutyunnik — https://github.com/IT-for-Prof/zabbix-edo-pki-monitor

    Arguments are positional ($args, not a param block): an argument starting with "-" must not turn into
    a parameter binding error on stderr.
#>

Set-StrictMode -Version 2.0

# ---------------------------------------------------------------- DER

function ConvertTo-PkiHex {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }
    [BitConverter]::ToString($Bytes).Replace('-', '')
}


function New-PkiTlv {
    param([int]$Tag, [byte[]]$Value)
    if ($null -eq $Value) { $Value = [byte[]]@() }
    $n = $Value.Length
    if ($n -lt 0x80) { $len = [byte[]]@($n) }
    elseif ($n -lt 0x100) { $len = [byte[]](0x81, $n) }
    elseif ($n -lt 0x10000) { $len = [byte[]](0x82, ($n -shr 8), ($n -band 0xFF)) }
    else { $len = [byte[]](0x83, ($n -shr 16), (($n -shr 8) -band 0xFF), ($n -band 0xFF)) }
    $out = [byte[]]::new(1 + $len.Length + $n)
    $out[0] = [byte]$Tag
    [Array]::Copy($len, 0, $out, 1, $len.Length)
    [Array]::Copy($Value, 0, $out, 1 + $len.Length, $n)
    , $out
}

function New-PkiOid {
    param([string]$Oid)
    $p = @($Oid.Split('.') | ForEach-Object { [long]$_ })
    $b = New-Object Collections.Generic.List[byte]
    $b.Add([byte](40 * $p[0] + $p[1]))
    foreach ($x in $p[2..($p.Count - 1)]) {
        $t = New-Object Collections.Generic.List[byte]
        $t.Insert(0, [byte]($x -band 0x7F)); $x = $x -shr 7
        while ($x -gt 0) { $t.Insert(0, [byte](($x -band 0x7F) -bor 0x80)); $x = $x -shr 7 }
        $b.AddRange($t)
    }
    New-PkiTlv 0x06 $b.ToArray()
}

# Unsigned big-endian bytes to a DER INTEGER (a leading zero keeps it positive).
function New-PkiInteger {
    param([byte[]]$Value)
    if ($Value[0] -ge 0x80) { $Value = [byte[]](@([byte]0) + $Value) }
    New-PkiTlv 0x02 $Value
}

# Header of one TLV at $Offset: @{ Tag; Off; Val; Len; End }. $null when the header itself is unreadable:
# past the buffer, indefinite length (not DER) or a length of more than 4 bytes. The value may extend past
# the buffer (the head of a 52 MB CRL); Get-PkiValue checks that before reading it.
function Read-PkiTlv {
    param([byte[]]$Bytes, [int]$Offset)
    if ($null -eq $Bytes -or $Offset -lt 0 -or $Offset + 2 -gt $Bytes.Length) { return $null }
    $first = [int]$Bytes[$Offset + 1]
    if ($first -lt 0x80) { return @{ Tag = [int]$Bytes[$Offset]; Off = $Offset; Val = $Offset + 2; Len = [long]$first; End = $Offset + 2 + [long]$first } }
    $n = $first -band 0x7F
    if ($n -eq 0 -or $n -gt 4 -or $Offset + 2 + $n -gt $Bytes.Length) { return $null }
    [long]$len = 0
    for ($i = 0; $i -lt $n; $i++) { $len = $len * 256 + $Bytes[$Offset + 2 + $i] }
    @{ Tag = [int]$Bytes[$Offset]; Off = $Offset; Val = $Offset + 2 + $n; Len = $len; End = $Offset + 2 + $n + $len }
}

# Children of a constructed TLV that lie inside both the parent and the buffer.
function Get-PkiChildren {
    param([byte[]]$Bytes, $Tlv)
    $list = New-Object Collections.ArrayList
    $o = $Tlv.Val
    $limit = [Math]::Min([long]$Tlv.End, [long]$Bytes.Length)
    while ($o -lt $limit) {
        $c = Read-PkiTlv $Bytes ([int]$o)
        if ($null -eq $c -or $c.End -gt $Tlv.End) { break }
        [void]$list.Add($c)
        $o = $c.End
    }
    $list.ToArray()
}

function Get-PkiValue {
    param([byte[]]$Bytes, $Tlv)
    if ($Tlv.End -gt $Bytes.Length) { throw 'DER value extends past the buffer' }
    $v = [byte[]]::new([int]$Tlv.Len)
    [Array]::Copy($Bytes, [int]$Tlv.Val, $v, 0, $v.Length)
    , $v
}

function Get-PkiTlvBytes {
    param([byte[]]$Bytes, $Tlv)
    if ($Tlv.End -gt $Bytes.Length) { throw 'DER element extends past the buffer' }
    $v = [byte[]]::new([int]($Tlv.End - $Tlv.Off))
    [Array]::Copy($Bytes, [int]$Tlv.Off, $v, 0, $v.Length)
    , $v
}

function ConvertFrom-PkiOid {
    param([byte[]]$Bytes, $Tlv)
    $v = Get-PkiValue $Bytes $Tlv
    if ($v.Length -eq 0) { throw 'empty OID' }
    $parts = New-Object Collections.Generic.List[string]
    $parts.Add([string][Math]::Min(2, [Math]::Floor($v[0] / 40))); $parts.Add([string]($v[0] - 40 * [Math]::Min(2, [Math]::Floor($v[0] / 40))))
    [long]$acc = 0
    for ($i = 1; $i -lt $v.Length; $i++) { $acc = $acc * 128 + ($v[$i] -band 0x7F); if ($v[$i] -lt 0x80) { $parts.Add([string]$acc); $acc = 0 } }
    $parts -join '.'
}

# UTCTime (0x17) or GeneralizedTime (0x18, fraction dropped) to a UTC DateTime.
function ConvertFrom-PkiTime {
    param([byte[]]$Bytes, $Tlv)
    $s = [Text.Encoding]::ASCII.GetString((Get-PkiValue $Bytes $Tlv))
    if ($Tlv.Tag -eq 0x17) { $f = 'yyMMddHHmmss' } elseif ($Tlv.Tag -eq 0x18) { $f = 'yyyyMMddHHmmss'; $s = $s -replace '\.\d+Z$', 'Z' } else { throw 'not a DER time' }
    if (-not $s.EndsWith('Z')) { throw 'DER time is not UTC' }
    [datetime]::ParseExact($s.TrimEnd('Z'), $f, [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal))
}

# ---------------------------------------------------------------- CRL

# First bytes of a CRL (or the whole list): @{ Total; Issuer; ThisUpdate; NextUpdate }, or $null when the bytes
# are not a CRL. Never throws. Total is the size declared by the outer DER header.
function Read-PkiCrlHead {
    param([byte[]]$Bytes)
    try {
        $outer = Read-PkiTlv $Bytes 0
        if ($null -eq $outer -or $outer.Tag -ne 0x30) { return $null }
        $tbs = Read-PkiTlv $Bytes $outer.Val
        if ($null -eq $tbs -or $tbs.Tag -ne 0x30) { return $null }
        $t = Read-PkiTlv $Bytes $tbs.Val
        if ($null -ne $t -and $t.Tag -eq 0x02) { $t = Read-PkiTlv $Bytes ([int]$t.End) }
        if ($null -eq $t -or $t.Tag -ne 0x30) { return $null }                       # signature algorithm
        $name = Read-PkiTlv $Bytes ([int]$t.End)
        if ($null -eq $name -or $name.Tag -ne 0x30) { return $null }                 # issuer
        $thisTlv = Read-PkiTlv $Bytes ([int]$name.End)
        if ($null -eq $thisTlv -or ($thisTlv.Tag -ne 0x17 -and $thisTlv.Tag -ne 0x18)) { return $null }
        $issuer = (New-Object Security.Cryptography.X509Certificates.X500DistinguishedName (, (Get-PkiTlvBytes $Bytes $name))).Name
        $r = @{ Total = [long]$outer.End; Issuer = $issuer; ThisUpdate = ConvertFrom-PkiTime $Bytes $thisTlv; NextUpdate = $null }
        $next = Read-PkiTlv $Bytes ([int]$thisTlv.End)
        if ($null -ne $next -and ($next.Tag -eq 0x17 -or $next.Tag -eq 0x18)) { $r.NextUpdate = ConvertFrom-PkiTime $Bytes $next }
        $r
    } catch { $null }
}

# AKI keyIdentifier of a CRL found by the structure of its extension (2.5.29.35), in the tail or in a whole list.
function Find-PkiCrlAki {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return $null }
    $hex = ConvertTo-PkiHex $Bytes
    $m = [regex]::Match($hex, '0603551D23(?:0101FF)?04(?:81..|82....|..)30(?:81..|82....|..)80([0-7][0-9A-F])')
    if (-not $m.Success) { return $null }
    $n = [Convert]::ToInt32($m.Groups[1].Value, 16) * 2
    if ($m.Index + $m.Length + $n -gt $hex.Length) { return $null }
    $hex.Substring($m.Index + $m.Length, $n)
}

# ---------------------------------------------------------------- certificates

function Get-PkiExtensionBytes {
    param($Cert, [string]$Oid)
    $e = $Cert.Extensions[$Oid]
    if ($null -eq $e) { return $null }
    , $e.RawData
}

$script:PkiAllCrlReasons = 510 # RFC 5280 ReasonFlags uses bits 1 through 8.

function Read-PkiCrlReasons {
    param([byte[]]$Bytes, $Field)
    if ($null -eq $Field) { return $script:PkiAllCrlReasons }
    $value = Get-PkiValue $Bytes $Field
    if ($value.Length -lt 2 -or $value.Length -gt 3 -or $value[0] -gt 7) { throw 'Invalid CRL reason flags' }
    $mask = 0
    for ($i = 1; $i -le 8; $i++) {
        $byte = 1 + [int][Math]::Floor($i / 8)
        if ($byte -lt $value.Length -and ($value[$byte] -band (128 -shr ($i % 8)))) { $mask = $mask -bor (1 -shl $i) }
    }
    if ($mask -eq 0) { throw 'Empty CRL reason flags' }
    $mask
}

function Get-PkiCrlNames {
    param([byte[]]$Bytes, $Field)
    $parts = @(Get-PkiChildren $Bytes $Field)
    if ($parts.Count -ne 1 -or $parts[0].Tag -ne 0xA0) { return @{ Names = @(); Other = $true } }
    $names = @(Get-PkiChildren $Bytes $parts[0])
    @{ Names = @($names | Where-Object { $_.Tag -eq 0x86 } | ForEach-Object { [Text.Encoding]::ASCII.GetString((Get-PkiValue $Bytes $_)) })
       Other = $names.Count -eq 0 -or @($names | Where-Object { $_.Tag -ne 0x86 }).Count -gt 0 }
}

function Get-PkiCrlPoints {
    param($Cert)
    $cdp = Get-PkiExtensionBytes $Cert '2.5.29.31'
    if ($null -eq $cdp) { return }
    $seq = Read-PkiTlv $cdp 0
    foreach ($dp in (Get-PkiChildren $cdp $seq)) {
        $fields = @(Get-PkiChildren $cdp $dp)
        $name = $fields | Where-Object { $_.Tag -eq 0xA0 } | Select-Object -First 1
        if (-not $name) { continue }
        $names = Get-PkiCrlNames $cdp $name
        $urls = @($names.Names | Where-Object { $_ -match '^http://' } | ForEach-Object { 'http://' + $_.Substring(7) })
        if ($urls.Count -eq 0) { continue }
        $reason = $fields | Where-Object { $_.Tag -eq 0x81 } | Select-Object -First 1
        @{ Urls = $urls; Names = $names.Names; Other = $names.Other
           Reasons = Read-PkiCrlReasons $cdp $reason; Indirect = @($fields | Where-Object { $_.Tag -eq 0xA2 }).Count -gt 0 }
    }
}

# http addresses of CDP and AIA (ocsp, caIssuers), in certificate order. DER, not Format(): the text form is
# localized. Other schemes (ldap) are dropped here; character checks are the caller's job.
function Get-PkiCertUrls {
    param($Cert)
    $points = @(Get-PkiCrlPoints $Cert)
    $r = @{ Cdp = @($points | ForEach-Object { $_.Urls }); CdpPoints = $points; Ocsp = @(); CaIssuers = @() }
    $isHttp = { param($u) $u -match '^(?i)http://' }
    $aia = Get-PkiExtensionBytes $Cert '1.3.6.1.5.5.7.1.1'
    if ($null -ne $aia) {
        $seq = Read-PkiTlv $aia 0
        foreach ($ad in (Get-PkiChildren $aia $seq)) {
            $parts = @(Get-PkiChildren $aia $ad)
            if ($parts.Count -lt 2 -or $parts[0].Tag -ne 0x06 -or $parts[1].Tag -ne 0x86) { continue }
            $u = [Text.Encoding]::ASCII.GetString((Get-PkiValue $aia $parts[1]))
            if (-not (& $isHttp $u)) { continue }
            switch (ConvertFrom-PkiOid $aia $parts[0]) {
                '1.3.6.1.5.5.7.48.1' { $r.Ocsp += $u }
                '1.3.6.1.5.5.7.48.2' { $r.CaIssuers += $u }
            }
        }
    }
    $r
}

function Get-PkiAki {
    param($Cert)
    $b = Get-PkiExtensionBytes $Cert '2.5.29.35'
    if ($null -eq $b) { return $null }
    $seq = Read-PkiTlv $b 0
    foreach ($c in (Get-PkiChildren $b $seq)) { if ($c.Tag -eq 0x80) { return ConvertTo-PkiHex (Get-PkiValue $b $c) } }
    $null
}

function Get-PkiSki {
    param($Cert)
    $e = $Cert.Extensions['2.5.29.14']
    if ($null -eq $e) { return $null }
    $e.SubjectKeyIdentifier.ToUpperInvariant()
}

# End of the private key usage period (2.5.29.16, notAfter [1]) or $null.
function Get-PkiPkupNotAfter {
    param($Cert)
    $b = Get-PkiExtensionBytes $Cert '2.5.29.16'
    if ($null -eq $b) { return $null }
    $seq = Read-PkiTlv $b 0
    foreach ($c in (Get-PkiChildren $b $seq)) {
        if ($c.Tag -eq 0x81) {
            $s = [Text.Encoding]::ASCII.GetString((Get-PkiValue $b $c))
            return [datetime]::ParseExact($s.TrimEnd('Z'), 'yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal))
        }
    }
    $null
}

# ---------------------------------------------------------------- OCSP

# RFC 6960 request with one SHA-1 CertID; SHA-1 CertID is accepted by every working responder measured.
function New-PkiOcspRequest {
    param($Cert, $Issuer)
    $sha1 = [Security.Cryptography.SHA1]::Create()
    $alg = New-PkiTlv 0x30 ((New-PkiOid '1.3.14.3.2.26') + [byte[]](0x05, 0x00))
    $serial = $Cert.GetSerialNumber(); [Array]::Reverse($serial)
    $certId = New-PkiTlv 0x30 ($alg + (New-PkiTlv 0x04 $sha1.ComputeHash($Cert.IssuerName.RawData)) + (New-PkiTlv 0x04 $sha1.ComputeHash($Issuer.PublicKey.EncodedKeyValue.RawData)) + (New-PkiInteger $serial))
    New-PkiTlv 0x30 (New-PkiTlv 0x30 (New-PkiTlv 0x30 (New-PkiTlv 0x30 $certId)))
}

function ConvertTo-PkiSerialKey {
    param([string]$Hex)
    $h = $Hex.ToUpperInvariant().TrimStart('0')
    if ($h -eq '') { return '0' }
    $h
}

# @{ ResponseStatus; CertStatus } — CertStatus good/revoked/unknown for the requested serial, $null when the
# response is not successful or does not answer about that serial. Throws when the bytes are not OCSP.
function Read-PkiOcspResponse {
    param([byte[]]$Bytes, [string]$SerialHex)
    $top = Read-PkiTlv $Bytes 0
    if ($null -eq $top -or $top.Tag -ne 0x30) { throw 'not an OCSP response' }
    $parts = @(Get-PkiChildren $Bytes $top)
    if ($parts.Count -lt 1 -or $parts[0].Tag -ne 0x0A) { throw 'not an OCSP response' }
    $r = @{ ResponseStatus = [int](Get-PkiValue $Bytes $parts[0])[0]; CertStatus = $null }
    if ($r.ResponseStatus -ne 0 -or $parts.Count -lt 2) { return $r }
    $rb = @(Get-PkiChildren $Bytes (@(Get-PkiChildren $Bytes $parts[1])[0]))
    if ($rb.Count -lt 2 -or $rb[1].Tag -ne 0x04) { throw 'OCSP responseBytes malformed' }
    $basic = Read-PkiTlv $Bytes ([int]$rb[1].Val)
    $tbs = @(Get-PkiChildren $Bytes $basic)[0]
    $want = ConvertTo-PkiSerialKey $SerialHex
    foreach ($field in (Get-PkiChildren $Bytes $tbs)) {
        if ($field.Tag -ne 0x30) { continue }                                         # responses: SEQUENCE OF SingleResponse
        foreach ($single in (Get-PkiChildren $Bytes $field)) {
            $sp = @(Get-PkiChildren $Bytes $single)
            if ($sp.Count -lt 2 -or $sp[0].Tag -ne 0x30) { continue }
            $idParts = @(Get-PkiChildren $Bytes $sp[0])
            if ($idParts.Count -lt 4 -or $idParts[3].Tag -ne 0x02) { continue }
            if ((ConvertTo-PkiSerialKey (ConvertTo-PkiHex (Get-PkiValue $Bytes $idParts[3]))) -ne $want) { continue }
            switch ($sp[1].Tag) { 0x80 { $r.CertStatus = 'good' } 0xA1 { $r.CertStatus = 'revoked' } 0x82 { $r.CertStatus = 'unknown' } }
            return $r
        }
    }
    $r
}

# ---------------------------------------------------------------- TSP

# RFC 3161 request with a GOST R 34.11-2012 256 imprint: working services grant GOST and reject SHA-256 (measured).
# The service signs whatever value it gets, so a random 32-byte imprint needs no hashing.
function New-PkiTspRequest {
    param([byte[]]$Imprint, [byte[]]$Nonce)
    $imprintTlv = New-PkiTlv 0x30 ((New-PkiTlv 0x30 (New-PkiOid '1.2.643.7.1.1.2.2')) + (New-PkiTlv 0x04 $Imprint))
    New-PkiTlv 0x30 ((New-PkiInteger ([byte[]]1)) + $imprintTlv + (New-PkiInteger $Nonce) + [byte[]](0x01, 0x01, 0xFF))
}

# OCSPResponseStatus (RFC 6960) for the operator.
$script:PkiOcspStatusText = @{ 1 = 'ответчик счёл запрос некорректным'; 2 = 'внутренняя ошибка ответчика'; 3 = 'ответчик просит повторить позже'
    5 = 'ответчик требует подписанный запрос'; 6 = 'ответчик не обслуживает сертификаты этого УЦ' }
# PKIFailureInfo bits (RFC 3161) by number.
$script:PkiFailInfoNames = @{ 0 = 'badAlg'; 2 = 'badRequest'; 5 = 'badDataFormat'; 14 = 'timeNotAvailable'; 15 = 'unacceptedPolicy'; 16 = 'unacceptedExtension'; 17 = 'addInfoNotAvailable'; 25 = 'systemFailure' }
$script:PkiStatusNames = @{ 0 = 'granted'; 1 = 'grantedWithMods'; 2 = 'rejection'; 3 = 'waiting'; 4 = 'revocationWarning'; 5 = 'revocationNotification' }

# @{ Status (PKIStatus); EchoOk; GenTime; KeyNotAfter; FailInfo (names); StatusText } — EchoOk only for granted answers echoing our nonce
# and imprint. Throws when the bytes are not a TimeStampResp.
function Read-PkiTspResponse {
    param([byte[]]$Bytes, [byte[]]$Imprint, [byte[]]$Nonce)
    $top = Read-PkiTlv $Bytes 0
    if ($null -eq $top -or $top.Tag -ne 0x30) { throw 'not a TSP response' }
    $parts = @(Get-PkiChildren $Bytes $top)
    if ($parts.Count -lt 1 -or $parts[0].Tag -ne 0x30) { throw 'not a TSP response' }
    $statusTlv = @(Get-PkiChildren $Bytes $parts[0])[0]
    if ($null -eq $statusTlv -or $statusTlv.Tag -ne 0x02) { throw 'not a TSP response' }
    $r = @{ Status = [int](Get-PkiValue $Bytes $statusTlv)[-1]; EchoOk = $false; GenTime = $null; KeyNotAfter = $null; SystemFailure = $false; FailInfo = @(); StatusText = '' }
    if ($r.Status -gt 1 -or $parts.Count -lt 2) {
        # PKIFailureInfo bit 25 (systemFailure) means the service reports its own failure, not a rejected request:
        # measured at ФНС 18.09.2026, 2 answers of 40, HTTP 200 with a 14-byte body and no statusString.
        # In the BIT STRING the first byte counts unused bits, so bit 25 is 0x40 of the fifth byte; a shorter
        # answer simply does not carry it (DER keeps unused bits zero).
        foreach ($child in @(Get-PkiChildren $Bytes $parts[0])) {
            # statusString: PKIFreeText, a SEQUENCE of UTF8String — the service's own words.
            if ($child.Tag -eq 0x30) {
                try { $r.StatusText = (@(Get-PkiChildren $Bytes $child | Where-Object { $_.Tag -eq 0x0C } | ForEach-Object { [Text.Encoding]::UTF8.GetString((Get-PkiValue $Bytes $_)) }) -join ' ') } catch { }
                continue
            }
            if ($child.Tag -ne 0x03) { continue }
            # failInfo is optional: a cut one must not undo the status already read.
            try { $bits = Get-PkiValue $Bytes $child } catch { continue }
            if ($bits.Count -ge 5 -and ([int]$bits[4] -band 0x40)) { $r.SystemFailure = $true }
            foreach ($bit in $script:PkiFailInfoNames.Keys | Sort-Object) {
                $i = 1 + ($bit -shr 3)
                if ($bits.Count -gt $i -and ([int]$bits[$i] -band (0x80 -shr ($bit % 8)))) { $r.FailInfo += $script:PkiFailInfoNames[$bit] }
            }
        }
        return $r
    }
    # The token is read as DER, not with SignedCms: without CryptoPro SignedCms.Decode refuses GOST algorithms
    # ("Unknown cryptographic algorithm", measured on a host without CryptoPro). Signatures are not checked anyway.
    # ContentInfo { OID, [0] SignedData { version, digestAlgorithms, encapContentInfo { OID, [0] OCTET STRING TSTInfo },
    #   [0] certificates, [1] crls, signerInfos } }
    $signedData = @(Get-PkiChildren $Bytes (@(Get-PkiChildren $Bytes $parts[1])[1]))[0]
    $sd = @(Get-PkiChildren $Bytes $signedData)
    $encap = @(Get-PkiChildren $Bytes $sd[2])
    $tst = Get-PkiValue $Bytes (@(Get-PkiChildren $Bytes $encap[1])[0])
    $certs = @(); $signerInfos = $null
    for ($i = 3; $i -lt $sd.Count; $i++) {
        if ($sd[$i].Tag -eq 0xA0) { $certs = @(Get-PkiChildren $Bytes $sd[$i]) }
        elseif ($sd[$i].Tag -eq 0x31) { $signerInfos = $sd[$i] }
    }
    $f = @(Get-PkiChildren $tst (Read-PkiTlv $tst 0))
    $mi = @(Get-PkiChildren $tst $f[2])
    $echoImprint = ConvertTo-PkiHex (Get-PkiValue $tst $mi[1])
    $r.GenTime = ConvertFrom-PkiTime $tst $f[4]
    $echoNonce = $null
    foreach ($x in $f[5..($f.Count - 1)]) { if ($null -ne $x -and $x.Tag -eq 0x02) { $echoNonce = ConvertTo-PkiHex (Get-PkiValue $tst $x); break } }
    $r.EchoOk = ($echoImprint -eq (ConvertTo-PkiHex $Imprint)) -and ($null -ne $echoNonce) -and ((ConvertTo-PkiSerialKey $echoNonce) -eq (ConvertTo-PkiSerialKey (ConvertTo-PkiHex $Nonce)))
    # Signer: the certificate named by the first SignerInfo (issuer and serial, or subject key identifier).
    if ($null -ne $signerInfos -and $certs.Count -gt 0) {
        $si = @(Get-PkiChildren $Bytes (@(Get-PkiChildren $Bytes $signerInfos)[0]))
        $sid = $si[1]
        foreach ($c in $certs) {
            try { $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, (Get-PkiTlvBytes $Bytes $c)) } catch { continue }
            $match = $false
            if ($sid.Tag -eq 0x30) {
                $ias = @(Get-PkiChildren $Bytes $sid)
                $match = ((ConvertTo-PkiHex (Get-PkiTlvBytes $Bytes $ias[0])) -eq (ConvertTo-PkiHex $cert.IssuerName.RawData)) -and
                    ((ConvertTo-PkiSerialKey (ConvertTo-PkiHex (Get-PkiValue $Bytes $ias[1]))) -eq (ConvertTo-PkiSerialKey $cert.SerialNumber))
            } elseif ($sid.Tag -eq 0x80) {
                $match = (ConvertTo-PkiHex (Get-PkiValue $Bytes $sid)) -eq (Get-PkiSki $cert)
            }
            if ($match) { $r.KeyNotAfter = Get-PkiPkupNotAfter $cert; break }
        }
    }
    $r
}

# ---------------------------------------------------------------- pass budget and HTTP

# Budgets, ms. The pass deadline stays under the item timeout {$PKI.TIMEOUT} = 120 s with room for the
# powershell.exe start (3.8-4.3 s measured through agent2) and for the agent killing the script.
$script:PkiBudget = @{ PassMs = 90000; DiscoveryMs = 30000; HttpMs = 5000; CsptestMs = 10000; MaxRedirects = 5 }
$script:PkiNotCheckedText = 'не проверено: проходу сборщика не хватило времени'
# csptest exit codes that mean "there is nothing to export here", measured on a live host 18.09.2026:
# a key-only container answers SCARD_E_NO_SUCH_CERTIFICATE (0x8010002C) for the key type it has and
# NTE_KEYSET_NOT_DEF (0x80090019) for the key type it does not have.
$script:PkiScardNoCertificate = -2146435028
$script:PkiNteKeysetNotDef = -2146893799
$script:PkiPass = [Diagnostics.Stopwatch]::StartNew()
$script:PkiPassBudgetMs = $script:PkiBudget.PassMs
# 'ip:port' of addresses that did not connect while another address of the same name did, for the rest of the pass:
# an OCSP responder is asked once per certificate, and every request would wait the budget out on the dead address.
$script:PkiDeadAddresses = @{}

function Start-PkiPass {
    param([int]$BudgetMs = $script:PkiBudget.PassMs)
    $script:PkiPass = [Diagnostics.Stopwatch]::StartNew()
    $script:PkiPassBudgetMs = $BudgetMs
    $script:PkiDeadAddresses = @{}
}

function Get-PkiPassRemainingMs { [Math]::Max(0, $script:PkiPassBudgetMs - [int]$script:PkiPass.ElapsedMilliseconds) }

function Test-PkiPassExpired { (Get-PkiPassRemainingMs) -le 0 }

# State of a network failure by socket error: 10 DNS, 20 timeout, 22 refused, 23 denied (firewall), 24 other.
function Get-PkiSocketState {
    param([Net.Sockets.SocketError]$SocketError)
    switch ($SocketError) {
        'HostNotFound' { return 10 }
        'NoData' { return 10 }
        'TryAgain' { return 10 }
        'TimedOut' { return 20 }
        'ConnectionRefused' { return 22 }
        'AccessDenied' { return 23 }
        default { return 24 }
    }
}


function Get-PkiErrorText {
    param($Exception)
    $x = $Exception.GetBaseException()
    if ($x -is [Net.Sockets.SocketException]) { return 'SOCKET_' + $x.SocketErrorCode.ToString().ToUpperInvariant() }
    $web = $Exception
    while ($null -ne $web -and $web -isnot [Net.WebException]) { $web = $web.InnerException }
    if ($null -ne $web -and $web.Status -ne [Net.WebExceptionStatus]::UnknownError) { return 'WEB_' + $web.Status.ToString().ToUpperInvariant() }
    if ($x -is [UnauthorizedAccessException] -or $x -is [Security.SecurityException]) { return 'ACCESS_DENIED' }
    if ($x -is [TimeoutException]) { return 'TIMEOUT' }
    if ($x -is [IO.IOException]) { return 'IO_ERROR' }
    'INTERNAL_ERROR'
}

# Server-supplied text for the operator: tags, entities, angle brackets, control characters and runs of spaces removed, cut to
# $Max characters. Server text is evidence, never parsed further.
function ConvertTo-PkiPlainText {
    param([string]$Text, [int]$Max = 120)
    # The regexes below go quadratic on hostile input (262 KB of '<script' took 106 s): only the start is shown anyway.
    if ($Text.Length -gt 4096) { $Text = $Text.Substring(0, 4096) }
    $t = $Text -replace '(?is)<(script|style)\b.*?</\1\s*>', ' ' -replace '(?s)<[^>]*>', ' '
    # Angle brackets go after decoding too: &lt;script&gt; must not come back as markup in an HTML e-mail.
    $t = [Net.WebUtility]::HtmlDecode($t) -replace '[\x00-\x1F\x7F<>]', ' ' -replace '\s+', ' '
    $t = $t.Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max - 1).TrimEnd() + [char]0x2026 }
    $t
}

# What a server answering with a failing code said: status line and the start of a text body.
function Get-PkiHttpErrorText {
    param($Response, [int]$TimeoutMs)
    $text = 'сервер ответил HTTP {0}' -f [int]$Response.StatusCode
    $phrase = ConvertTo-PkiPlainText ([string]$Response.StatusDescription) 60
    if ($phrase) { $text += ' ' + $phrase }
    if ($TimeoutMs -le 0 -or [string]$Response.ContentType -notmatch '^\s*(text/|application/(json|xml|problem))') { return $text }
    try {
        $st = $Response.GetResponseStream()
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $buf = [byte[]]::new(4096); $n = 0
        # A dripping server must not stretch the request: every read gets what is left of the budget.
        while ($n -lt $buf.Length) {
            $left = $TimeoutMs - [int]$sw.ElapsedMilliseconds
            if ($left -le 0) { break }
            if ($st.CanTimeout) { $st.ReadTimeout = $left }
            $k = $st.Read($buf, $n, $buf.Length - $n); if ($k -le 0) { break }; $n += $k
        }
        # Without a declared charset: UTF-8 if the bytes are valid UTF-8, else windows-1251 (IIS pages of Russian CAs).
        $enc = $null
        if ([string]$Response.ContentType -match 'charset=\s*"?([A-Za-z0-9_-]+)') { try { $enc = [Text.Encoding]::GetEncoding($Matches[1]) } catch { } }
        if ($null -eq $enc) {
            # The 4 KB cut may split the last UTF-8 character (up to 3 bytes of it): drop those before deciding.
            $strict = New-Object Text.UTF8Encoding($false, $true)
            $body = $null
            foreach ($cut in 0..[Math]::Min(3, $n)) { try { $body = $strict.GetString($buf, 0, $n - $cut); break } catch { } }
            if ($null -eq $body) { $body = [Text.Encoding]::GetEncoding(1251).GetString($buf, 0, $n) }
        } else { $body = $enc.GetString($buf, 0, $n) }
        $body = ConvertTo-PkiPlainText $body
    } catch { return $text }
    # A body that only repeats the status line adds nothing.
    if ($body -and $body -ne $phrase) { $text += ': «' + $body + '»' }
    $text
}

# IPv4 addresses of a name, $null when the resolver does not answer in time; a resolver error is thrown.
# shortcut: IPv4 only, revisit when a CA name gets AAAA records (a host without an IPv6 route would see every AAAA dead).
function Resolve-PkiHostAddress {
    param([string]$Name, [int]$TimeoutMs)
    $t = [Net.Dns]::GetHostAddressesAsync($Name)
    if (-not $t.Wait($TimeoutMs)) { return $null }
    , @($t.Result | Where-Object { $_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork } | ForEach-Object { $_.IPAddressToString } | Select-Object -Unique)
}

# Connects to all addresses at once: HttpWebRequest tries them one by one, and a dead one costs the 21 s of the
# Windows connect timeout, longer than the budget. Returns @{ Ip; Port; Failed; Pending } for the first address
# that connects; Pending are the probes still connecting, for Complete-PkiRace. Without a winner the probe error
# that says the most is thrown: a firewall (the host's to fix), then a refusal, then a timeout.
function Select-PkiAddress {
    param([string[]]$Addresses, [int]$Port, [int]$TimeoutMs)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $probes = @{}
    foreach ($ip in $Addresses) { $c = New-Object Net.Sockets.TcpClient; $t = $c.ConnectAsync([Net.IPAddress]::Parse($ip), $Port); $probes[$t] = @{ Ip = $ip; Client = $c; Task = $t } }
    $failed = New-Object Collections.ArrayList
    $errors = New-Object Collections.ArrayList
    while ($probes.Count) {
        $tasks = [Threading.Tasks.Task[]]@($probes.Keys)
        $i = [Threading.Tasks.Task]::WaitAny($tasks, [Math]::Max(0, $TimeoutMs - [int]$sw.ElapsedMilliseconds))
        if ($i -lt 0) { break }
        $p = $probes[$tasks[$i]]; $probes.Remove($tasks[$i])
        # Closed at once, the winner too: the request opens its own connection, an idle probe would hold the server.
        $p.Client.Close()
        if ($tasks[$i].IsFaulted) { [void]$failed.Add($p.Ip); [void]$errors.Add($tasks[$i].Exception.GetBaseException()); continue }
        return @{ Ip = $p.Ip; Port = $Port; Failed = @($failed); Pending = @($probes.Values) }
    }
    foreach ($p in $probes.Values) { $p.Client.Close() }
    $rank = { $s = Get-PkiSocketState $_.SocketErrorCode; if ($s -eq 23) { 0 } elseif ($s -eq 22) { 1 } else { 2 } }
    $best = @($errors | Where-Object { $_ -is [Net.Sockets.SocketException] } | Sort-Object $rank)
    if ($best.Count) { throw $best[0] }
    throw [TimeoutException]::new()
}

# Dead addresses of the races of one request. Losing a race is not death: a probe still connecting gets the rest
# of the budget, waited once for all hops. What did not connect is remembered for the pass. -Shortened: the pass
# deadline cut the budget, and a probe still connecting then says nothing about its address; a refusal still does.
function Complete-PkiRace {
    param([object[]]$Races, [int]$TimeoutMs, [switch]$Shortened)
    $pending = @($Races | ForEach-Object { $_.Pending })
    if ($pending.Count) {
        try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($pending | ForEach-Object { $_.Task }), [Math]::Max(0, $TimeoutMs)) } catch { }
        foreach ($p in $pending) { $p.Client.Close() }
    }
    @(foreach ($race in $Races) {
        $lost = @($race.Pending | Where-Object { $_.Task.IsFaulted -or (-not $Shortened -and $_.Task.Status -ne [Threading.Tasks.TaskStatus]::RanToCompletion) } | ForEach-Object { $_.Ip })
        foreach ($ip in @($race.Failed) + $lost) { $script:PkiDeadAddresses["${ip}:$($race.Port)"] = $true }
        $race.Known; $race.Failed; $lost
    }) | Select-Object -Unique
}

# One HTTP exchange through the agent's own network path (no proxy, no credentials), redirects followed by hand.
# Returns @{ State; Http; Ms; Bytes; More; Total; Error; FinalUrl; Dead }: State 0 for a final 200/206, 30 for other
# codes, too many redirects or a redirect off http://, 10-24 for network failures. The budget covers the whole
# exchange including the body, and never exceeds what is left of the pass. A name with several addresses is asked
# through the first that connects; Dead lists those of them that did not connect within the budget.
function Invoke-PkiHttp {
    param(
        [Parameter(Mandatory)] [string] $Url,
        [string] $Method = 'GET',
        [byte[]] $Body = $null,
        [string] $ContentType = $null,
        $RangeFrom = $null,
        $RangeTo = $null,
        [int] $Tail = 0,
        [int] $MaxBytes = 16384,
        [int] $TimeoutMs = $script:PkiBudget.HttpMs,
        [switch] $FullCrl,
        [string] $ETag,
        [string] $ValidatorUrl
    )
    $budget = [Math]::Min($TimeoutMs, (Get-PkiPassRemainingMs))
    $headerBudget = if ($FullCrl) { [Math]::Min($budget, $script:PkiBudget.HttpMs) } else { $budget }
    $shortened = $budget -lt $TimeoutMs
    $r = @{ State = 0; Http = -1; Ms = -1; Bytes = [byte[]]@(); More = $false; Total = $null; Error = ''; FinalUrl = $Url; Dead = @()
        ETag = ''; Conditional = $false }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $current = [Uri]$Url
    $races = New-Object Collections.ArrayList
    try {
        for ($hop = 0; ; $hop++) {
            $left = $headerBudget - [int]$sw.ElapsedMilliseconds
            $pinned = $null
            if ($left -gt 0 -and $current.HostNameType -eq [UriHostNameType]::Dns) {
                # HttpWebRequest.Timeout does not cover name resolution (up to 15 s by its documentation): the name
                # is resolved first within the budget, the request then gets the answer from the resolver cache.
                $ips = Resolve-PkiHostAddress $current.DnsSafeHost $left
                if ($null -eq $ips) { $r.State = 20; $r.Error = "имя $($current.DnsSafeHost) не разрешилось за $left мс"; return $r }
                $left = $headerBudget - [int]$sw.ElapsedMilliseconds
                if ($ips.Count -ge 2 -and $left -gt 0) {
                    $port = $current.Port
                    $known = @($ips | Where-Object { $script:PkiDeadAddresses.ContainsKey("${_}:$port") })
                    $candidates = @($ips | Where-Object { $known -notcontains $_ })
                    # One candidate left (the others known dead): nothing to race, the request reports its failure itself.
                    if ($candidates.Count -eq 1) { $race = @{ Ip = $candidates[0]; Port = $port; Failed = @(); Pending = @() } }
                    elseif ($candidates.Count) { $race = Select-PkiAddress $candidates $port $left }
                    else { $race = $null }
                    if ($race) {
                        $race.Known = $known
                        [void]$races.Add($race)
                        $pinned = $race.Ip
                        $left = $headerBudget - [int]$sw.ElapsedMilliseconds
                    }
                }
            }
            if ($left -le 0) { $r.State = 20; $r.Error = "нет ответа за $budget мс"; return $r }
            # A failure after a redirect has no answer of its own: the code of the previous hop would mislead.
            $r.Http = -1
            if ($pinned) {
                $target = New-Object UriBuilder $current; $target.Host = $pinned
                $q = [Net.HttpWebRequest]::Create($target.Uri)
                $q.Host = $current.Authority
            } else { $q = [Net.HttpWebRequest]::Create($current) }
            $q.Proxy = $null
            $q.Method = $Method
            $q.AllowAutoRedirect = $false
            $q.KeepAlive = $false
            $q.UseDefaultCredentials = $false
            $q.UserAgent = 'edo-pki-monitor'
            $q.Timeout = $left
            $q.ReadWriteTimeout = $left
            $r.Conditional = $FullCrl -and $ETag -and $current.AbsoluteUri -ceq $ValidatorUrl
            if ($FullCrl) { $r.FinalUrl = $current.AbsoluteUri; $q.Headers['Cache-Control'] = 'no-cache' }
            if ($r.Conditional) { $q.Headers['If-None-Match'] = $ETag }
            if ($Tail -gt 0) { $q.AddRange(-$Tail) } elseif ($null -ne $RangeFrom) { $q.AddRange([long]$RangeFrom, [long]$RangeTo) }
            if ($null -ne $Body) {
                $q.ContentType = $ContentType
                $q.ContentLength = $Body.Length
                $s = $q.GetRequestStream(); $s.Write($Body, 0, $Body.Length); $s.Close()
            }
            # .NET Framework reads the whole body of a failing answer (up to 64 KB) before it returns the response, and
            # neither Timeout nor ReadWriteTimeout bounds that while the bytes keep coming: the wait is bounded here.
            $t = $q.GetResponseAsync()
            if ([Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($t), [Math]::Max(0, $headerBudget - [int]$sw.ElapsedMilliseconds)) -lt 0) { $q.Abort(); throw [TimeoutException]::new() }
            if ($t.IsFaulted) {
                $e = $t.Exception.InnerException
                if ($e -is [Net.WebException] -and $null -ne $e.Response) { $p = $e.Response } else { throw $e }
            } else { $p = $t.Result }
            try {
                $r.Http = [int]$p.StatusCode
                $r.ETag = [string]$p.Headers['ETag']
                if ($r.Http -in 301, 302, 303, 307, 308) {
                    $location = $p.Headers['Location']
                    if (-not $location) { $r.State = 30; $r.Error = "сервер ответил HTTP $($r.Http) без адреса переадресации"; return $r }
                    if ($hop + 1 -ge $script:PkiBudget.MaxRedirects + 1) { $r.State = 30; $r.Error = "больше $($script:PkiBudget.MaxRedirects) переадресаций подряд"; return $r }
                    $next = $null
                    if (-not [Uri]::TryCreate($current, $location, [ref]$next) -or $next.Scheme -ne 'http') {
                        $r.State = 30; $r.Error = 'переадресация на {0} не выполнена: разрешён только http://' -f (ConvertTo-PkiPlainText $location 100); return $r
                    }
                    $current = $next
                    $r.FinalUrl = $next.AbsoluteUri
                    continue
                }
                if ($FullCrl -and $r.Http -eq 304) { return $r }
                if ($r.Http -ne 200 -and $r.Http -ne 206) { $r.State = 30; $r.Error = Get-PkiHttpErrorText $p ($headerBudget - [int]$sw.ElapsedMilliseconds); return $r }
                if ($FullCrl -and ($r.Http -ne 200 -or $p.ContentLength -gt $MaxBytes)) { $r.State = 1; return $r }
                $cr = $p.Headers['Content-Range']
                if ($cr -match '/(\d+)\s*$') { $r.Total = [long]$Matches[1] }
                $st = $p.GetResponseStream()
                $buf = [byte[]]::new(16384)
                $ms = if ($FullCrl -and $p.ContentLength -gt 0) { New-Object IO.MemoryStream ([int]$p.ContentLength) } else { New-Object IO.MemoryStream }
                while ($true) {
                    $left = $budget - [int]$sw.ElapsedMilliseconds
                    if ($left -le 0) { $r.State = 20; $r.Error = "тело ответа не получено за $budget мс"; return $r }
                    # PowerShell 7 streams have no read timeout; there the request timeout alone bounds the body.
                    if ($st.CanTimeout) { $st.ReadTimeout = $left }
                    $want = [Math]::Min($buf.Length, $MaxBytes + 1 - [int]$ms.Length)
                    if ($want -le 0) { break }
                    if ($FullCrl -and -not $st.CanTimeout) {
                        $read = $st.ReadAsync($buf, 0, $want)
                        if ([Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($read), $left) -lt 0) { throw [TimeoutException]::new() }
                        $n = $read.GetAwaiter().GetResult()
                    } else { $n = $st.Read($buf, 0, $want) }
                    if ($n -le 0) { break }
                    $ms.Write($buf, 0, $n)
                }
                if ($ms.Length -gt $MaxBytes) {
                    $r.More = $true
                    if ($FullCrl) { $r.State = 1; return $r }
                    $r.Bytes = [byte[]]::new($MaxBytes)
                    [Array]::Copy($ms.GetBuffer(), $r.Bytes, $MaxBytes)
                } elseif ($FullCrl -and $ms.Length -eq $ms.Capacity) {
                    $r.Bytes = $ms.GetBuffer()
                } else {
                    $r.Bytes = $ms.ToArray()
                }
                return $r
            } finally {
                # Abort before Close: closing a response on .NET Framework drains the rest of the body (a 52 MB list).
                $q.Abort()
                $p.Close()
            }
        }
    } catch {
        $x = $_.Exception.GetBaseException()
        $code = Get-PkiErrorText $_.Exception
        # PowerShell wraps the WebException (MethodInvocationException), so its Status is looked up along the chain.
        $web = $_.Exception
        while ($null -ne $web -and $web -isnot [Net.WebException]) { $web = $web.InnerException }
        if ($x -is [Net.Sockets.SocketException]) { $r.State = Get-PkiSocketState $x.SocketErrorCode }
        elseif ($null -ne $web -and $web.Status -eq [Net.WebExceptionStatus]::NameResolutionFailure) { $r.State = 10 }
        elseif (($null -ne $web -and $web.Status -eq [Net.WebExceptionStatus]::Timeout) -or $x -is [TimeoutException]) { $r.State = 20 }
        else { $r.State = 24 }
        if ($r.State -eq 24 -and $sw.ElapsedMilliseconds -ge $budget) { $r.State = 20 }
        $peer = $current.Authority
        $r.Error = switch ($r.State) {
            10 { "имя $($current.DnsSafeHost) не найдено в DNS" }
            20 { "нет ответа от $peer за $budget мс" }
            22 { "$peer отклоняет соединение" }
            23 { "соединение с $peer запрещено на хосте" }
            default {
                $what = @{ WEB_CONNECTIONCLOSED = 'сервер закрыл соединение'; WEB_RECEIVEFAILURE = 'ответ оборвался'; WEB_SENDFAILURE = 'запрос не отправлен'
                    WEB_SERVERPROTOCOLVIOLATION = 'сервер нарушил протокол HTTP'; SOCKET_CONNECTIONRESET = 'сервер сбросил соединение' }[$code]
                if ($what) { "${peer}: $what" } else { "${peer}: сетевая ошибка $code" }
            }
        }
        return $r
    } finally {
        $r.Ms = [int]$sw.ElapsedMilliseconds
        # A timeout of a budget shortened by the pass deadline says nothing about the address.
        if ($r.State -eq 20 -and $shortened -and (-not $FullCrl -or $sw.ElapsedMilliseconds -ge $budget)) { $r.State = 90; $r.Error = $script:PkiNotCheckedText }
        elseif ($r.State -ne 0 -and $r.FinalUrl -ne $Url) { $r.Error += ' (после переадресации на {0})' -f $r.FinalUrl }
        if ($races.Count) { $r.Dead = @(Complete-PkiRace $races ($budget - [int]$sw.ElapsedMilliseconds) -Shortened:$shortened) }
    }
}

# ---------------------------------------------------------------- discovery

# Addresses from macros and from certificates pass the same check: they reach item keys, JSONPath filters and
# HttpWebRequest. No %, ?, &, quotes or spaces (agent2 refuses some in key parameters, cmd.exe expands %VAR%).
$script:PkiUrlPattern = '^http://[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._/-]*)?\z'

function Test-PkiUrl {
    param([string]$Url)
    [bool]($Url.Length -le 256 -and $Url -cmatch $script:PkiUrlPattern)
}

# Short certificate id without owner data: the first 8 hex digits of SHA-256 of the thumbprint.
function Get-PkiCertId {
    param($Cert)
    (ConvertTo-PkiHex ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($Cert.Thumbprint)))).Substring(0, 8)
}

function Get-PkiStateDiagnostic {
    param([int]$State)
    if ($State -eq 0) { return @{ Reason = 'VALID'; Action = 'NONE' } }
    if ($State -eq 2) { return @{ Reason = 'CDP_PARTIAL_ADDRESS'; Action = 'REPORT_TO_CA' } }
    if ($State -eq 10) { return @{ Reason = 'CDP_DNS_FAIL'; Action = 'FIX_DNS' } }
    if ($State -eq 23) { return @{ Reason = 'CDP_NETWORK_FAIL'; Action = 'CHECK_FIREWALL' } }
    if ($State -in @(20, 22, 24)) { return @{ Reason = 'CDP_NETWORK_FAIL'; Action = 'CHECK_NETWORK' } }
    if ($State -ge 30 -and $State -le 39) { return @{ Reason = 'CDP_HTTP_FAIL'; Action = 'CHECK_ENDPOINT' } }
    if ($State -eq 43) { return @{ Reason = 'AKI_MISMATCH'; Action = 'CHECK_PKI' } }
    if ($State -eq 42) { return @{ Reason = 'UNKNOWN'; Action = 'CHECK_PKI' } }
    if ($State -eq 44) { return @{ Reason = 'EXPIRED_CRL'; Action = 'REFRESH_CRL' } }
    if ($State -eq 52) { return @{ Reason = 'SERVICE_FAILURE'; Action = 'CONTACT_CA' } }
    if ($State -eq 90) { return @{ Reason = 'UNKNOWN'; Action = 'RETRY_COLLECTOR' } }
    @{ Reason = 'UNKNOWN'; Action = 'CHECK_ENDPOINT' }
}

function Get-PkiSourceDiagnostic {
    param([string]$Reason = 'UNKNOWN')
    switch ($Reason) {
        'CSP_NOT_INSTALLED' { return @{ Reason = $Reason; Action = 'CHECK_CSP' } }
        'ACCESS_DENIED' { return @{ Reason = $Reason; Action = 'CHECK_ACCESS' } }
        'ENUM_TIMEOUT' { return @{ Reason = $Reason; Action = 'RETRY_COLLECTOR' } }
        'ENUM_EXIT_NONZERO' { return @{ Reason = $Reason; Action = 'CHECK_SOURCE' } }
        'CACHE_FAILURE' { return @{ Reason = $Reason; Action = 'CHECK_CACHE' } }
        'SOURCE_NOT_VISIBLE' { return @{ Reason = $Reason; Action = 'CHECK_SOURCE' } }
        default { return @{ Reason = 'UNKNOWN'; Action = 'CHECK_SOURCE' } }
    }
}

# What the operator reads in the problem: reason and action stay machine codes in the JSON, the diagnostic is one
# sentence "what happened. Что делать: ...". It lands in CHAR items (255 characters), so it is cut to 250.
$script:PkiActionText = @{
    NONE = ''
    FIX_DNS = 'проверить DNS-серверы хоста и разрешение этого имени'
    CHECK_FIREWALL = 'проверить исходящие правила брандмауэра хоста'
    CHECK_NETWORK = 'проверить доступ хоста к узлу; если с других хостов так же — узел недоступен у УЦ'
    CHECK_ENDPOINT = 'сравнить с другими хостами: если ошибка у всех — проблема на стороне УЦ'
    CONTACT_CA = 'сбой на стороне УЦ, хост ни при чём; если не проходит за час — сообщить в УЦ'
    REPORT_TO_CA = 'узел работает через другой адрес, хост ни при чём; если держится — сообщить в УЦ'
    CHECK_PKI = 'сверить адрес и ключ УЦ с сертификатом: возможно, УЦ сменил ключ или адрес'
    REFRESH_CRL = 'обновить список отзыва на хосте; если он не обновляется — сообщить в УЦ'
    INSTALL_CRL = 'установить список отзыва УЦ на хост'
    FIX_DNS_OR_INSTALL_CRL = 'починить DNS хоста или установить список отзыва вручную'
    CHECK_NETWORK_OR_INSTALL_CRL = 'восстановить доступ к адресу списка или установить список вручную'
    RETRY_COLLECTOR = 'дождаться следующего прохода; если повторяется — сократить число проверяемых адресов'
    CHECK_CSP = 'проверить установку КриптоПро CSP'
    CHECK_ACCESS = 'проверить права учётной записи агента на хранилище'
    CHECK_SOURCE = 'проверить источник сертификатов на хосте'
    CHECK_CACHE = 'проверить каталог кэша сборщика и права на него'
    CHECK_APPLICABILITY = 'объявить адреса в {$PKI.CRL.URLS} или отвязать шаблон'
    DETACH_TEMPLATE = 'отвязать шаблон от хоста'
    CHECK_OUTPUT_BUDGET = 'сократить число проверяемых адресов'
}
$script:PkiReasonText = @{
    MISSING_CRL = 'список отзыва УЦ не установлен на хосте'
    EXPIRED_CRL = 'установленный на хосте список отзыва УЦ просрочен'
    CSP_NOT_INSTALLED = 'КриптоПро CSP не найден: контейнеры не прочитаны'
    ACCESS_DENIED = 'нет доступа к хранилищу сертификатов'
    ENUM_TIMEOUT = 'перечисление контейнеров КриптоПро не уложилось во время'
    ENUM_EXIT_NONZERO = 'перечисление контейнеров КриптоПро завершилось ошибкой'
    CACHE_FAILURE = 'кэш сертификатов контейнеров недоступен'
    SOURCE_NOT_VISIBLE = 'хранилище сертификатов не открылось'
    NO_SIGNING_OBJECTS = 'на хосте нет ни сертификатов, ни объявленных адресов'
    MONITORING_NOT_APPLICABLE = 'мониторинг подписи отключён макросом {$PKI.APPLICABLE}=0'
    UNKNOWN = 'причина не установлена'
}

function Format-PkiDiagnostic {
    param([string]$What, [string]$Action)
    $todo = [string]$script:PkiActionText[$Action]
    $tail = if ($todo) { '. Что делать: ' + $todo } else { '' }
    $What = $What.Trim()
    if ($What -and $What -notmatch '^[a-z]+://') { $What = $What.Substring(0, 1).ToUpperInvariant() + $What.Substring(1) }
    $room = 250 - $tail.Length
    if ($What.Length -gt $room) { $What = $What.Substring(0, $room - 1).TrimEnd() + [char]0x2026 }
    $What + $tail
}

# A row that passed every check through one address of its node while others did not connect: state 2, healthy class.
# Any failure of the check itself wins: only a row still at 0 changes.
function Set-PkiPartialAddress {
    param($Row, [object[]]$Dead)
    $ips = @($Dead | Where-Object { $_ } | Select-Object -Unique)
    if ($Row.state -ne 0 -or $ips.Count -eq 0) { return $Row }
    $Row.state = 2
    $Row.error = 'не отвечают адреса узла: {0}; запрос прошёл через другой' -f ($ips -join ', ')
    Set-PkiRowDiagnostic $Row
}

function Set-PkiRowDiagnostic {
    param($Row, [switch]$PreserveReason)
    if (-not $PreserveReason) {
        $d = Get-PkiStateDiagnostic ([int]$Row.state)
        $Row.reason = $d.Reason
        $Row.action = $d.Action
    }
    if ($Row.reason -eq 'VALID') { $Row.diagnostic = ''; return $Row }
    if ($Row.Contains('error')) { $what = [string]$Row.error }
    else {
        # A local list: its own state, and the network evidence when every address of the list fails alike.
        $what = [string]$script:PkiReasonText[[string]$Row.reason]
        if ($Row.reason -eq 'EXPIRED_CRL' -and $Row.hours_left -lt 0) { $what += (' {0:0} ч назад' -f -$Row.hours_left) }
        if ($Row.Contains('endpoint') -and $Row.endpoint) {
            $net = if ($Row.network_reason -eq 'CDP_DNS_FAIL') { 'имя не найдено в DNS' } else { 'узел не отвечает' }
            $what += '; скачать его с {0} нельзя: {1}' -f $Row.endpoint, $net
        }
    }
    if (-not $what) { $what = $script:PkiReasonText.UNKNOWN }
    $Row.diagnostic = Format-PkiDiagnostic $what $Row.action
    $Row
}


function Add-PkiExpected {
    param($Map, [string]$Url, [string]$Ca, [string]$Issuer, $Aki)
    if (-not $Map.Contains($Url)) { $Map[$Url] = @{ Ca = $Ca; Expected = New-Object Collections.ArrayList; Explicit = $false } }
    foreach ($x in $Map[$Url].Expected) { if ($x.Issuer -eq $Issuer -and $x.Aki -eq $Aki) { return } }
    [void]$Map[$Url].Expected.Add(@{ Issuer = $Issuer; Aki = $Aki })
}

# From valid certificates to what gets checked: CRL and caIssuers addresses with the expected issuer and AKI of the
# link that announces them, OCSP by certificate with its issuer, and the CAs whose local CRL is needed (issuers of
# non-self-signed links that have an http CDP). A refused address only raises Incomplete.
function Get-PkiDiscovery {
    param([object[]]$Certificates = @(), [object[]]$ExtraStore = @(), [string[]]$ExplicitCrlUrls = @(), [datetime]$Now = [datetime]::UtcNow, [hashtable]$CertificateSources = @{})
    $d = @{ Crl = [ordered]@{}; CrlTargets = [ordered]@{}; Aia = [ordered]@{}; Ocsp = New-Object Collections.ArrayList; Cas = [ordered]@{}; Incomplete = 0 }
    $chains = [Diagnostics.Stopwatch]::StartNew()
    $seen = @{}; $ocspSeen = @{}
    foreach ($c in @($Certificates)) {
        if ($null -eq $c -or $seen.ContainsKey($c.Thumbprint)) { continue }
        $seen[$c.Thumbprint] = $true
        if ($c.NotBefore.ToUniversalTime() -gt $Now -or $c.NotAfter.ToUniversalTime() -lt $Now) { continue }
        # Building a chain may fetch caIssuers (1 s each): past its own share the rest is a gap. The share is counted
        # from here, not from the pass start, so a slow container extraction does not empty the address lists.
        if ($chains.ElapsedMilliseconds -ge $script:PkiBudget.DiscoveryMs) { $d.Incomplete++; continue }
        $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(1)
        foreach ($x in @($ExtraStore)) { if ($null -ne $x) { [void]$chain.ChainPolicy.ExtraStore.Add($x) } }
        try {
            $trusted = $chain.Build($c)
            $links = @($chain.ChainElements | ForEach-Object { $_.Certificate })
        } finally { $chain.Reset() }
        for ($i = 0; $i -lt $links.Count; $i++) {
            $e = $links[$i]
            $issuer = $null; if ($i + 1 -lt $links.Count) { $issuer = $links[$i + 1] }
            $selfSigned = (ConvertTo-PkiHex $e.SubjectName.RawData) -eq (ConvertTo-PkiHex $e.IssuerName.RawData)
            try { $urls = Get-PkiCertUrls $e; $aki = Get-PkiAki $e }
            catch { $d.Incomplete++; continue }
            $ca = $e.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $true)
            $source = 'UNKNOWN'
            if ($CertificateSources.ContainsKey($c.Thumbprint)) { $source = [string]$CertificateSources[$c.Thumbprint] }
            $cdpUrls = New-Object Collections.ArrayList
            foreach ($u in $urls.Cdp) {
                if (-not (Test-PkiUrl $u)) { $d.Incomplete++; continue }
                [void]$cdpUrls.Add($u)
                Add-PkiExpected $d.Crl $u $ca $e.Issuer $aki
            }
            foreach ($raw in $urls.CaIssuers) {
                $u = 'http://' + $raw.Substring(7)
                if (-not (Test-PkiUrl $u)) { $d.Incomplete++; continue }
                Add-PkiExpected $d.Aia $u $ca $e.Issuer $aki
            }
            foreach ($raw in $urls.Ocsp) {
                $u = 'http://' + $raw.Substring(7)
                if (-not (Test-PkiUrl $u)) { $d.Incomplete++; continue }
                if ($ocspSeen.ContainsKey($e.Thumbprint)) { continue }
                $ocspSeen[$e.Thumbprint] = $true
                [void]$d.Ocsp.Add(@{ Cert = $e; Issuer = $issuer; Url = $u; Id = Get-PkiCertId $e; Ca = $ca; Source = $source; NotAfter = $e.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd') })
            }
            if ($cdpUrls.Count -gt 0 -and (-not $selfSigned -or $issuer)) {
                if (-not $d.CrlTargets.Contains($e.Thumbprint) -or (-not $d.CrlTargets[$e.Thumbprint].Trusted -and $trusted)) {
                    $d.CrlTargets[$e.Thumbprint] = @{ Cert = $e; Issuer = $issuer; Id = Get-PkiCertId $e; Trusted = $trusted; Points = $urls.CdpPoints }
                }
            }
            if (-not $selfSigned -and $cdpUrls.Count -gt 0) {
                $key = 'name:' + $e.Issuer
                if ($aki) { $key = $aki }
                if (-not $d.Cas.Contains($key)) { $d.Cas[$key] = @{ Ca = $ca; Aki = $aki; Issuer = $e.Issuer; Source = $source; CdpUrls = New-Object Collections.ArrayList } }
                if ($d.Cas[$key].Source -eq 'UNKNOWN' -and $source -ne 'UNKNOWN') { $d.Cas[$key].Source = $source }
                foreach ($cdp in $cdpUrls) { if (-not $d.Cas[$key].CdpUrls.Contains($cdp)) { [void]$d.Cas[$key].CdpUrls.Add($cdp) } }
            }
        }
    }
    foreach ($raw in @($ExplicitCrlUrls)) {
        if (-not $raw) { continue }
        if (-not (Test-PkiUrl $raw)) { $d.Incomplete++; continue }
        if (-not $d.Crl.Contains($raw)) { $d.Crl[$raw] = @{ Ca = ([Uri]$raw).Host; Expected = New-Object Collections.ArrayList; Explicit = $true } }
    }
    $d
}

# A certificate is a CA certificate only when basicConstraints says so. Its absence means an end-entity
# certificate (RFC 5280 4.2.1.9), and certificates of individuals often carry no such extension.
function Test-PkiCaCertificate {
    param($Certificate)
    foreach ($e in $Certificate.Extensions) {
        if ($e.Oid.Value -ne '2.5.29.19') { continue }
        try { return [bool]([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$e).CertificateAuthority } catch { return $false }
    }
    $false
}

function Get-PkiStoreCertificates {
    param([string[]]$Stores = @(), [string]$Location = 'LocalMachine')
    # Machine stores keep their historical source name; user stores (manual mode) are told apart by a prefix.
    $prefix = 'store:'; if ($Location -eq 'CurrentUser') { $prefix = 'user:' }
    # CaCerts are certificates of certification authorities found in a signing store. They are not host
    # certificates, so their chains are not monitored, but they stay in Certs for chain building: a link that
    # lives only in this store must still be reachable, or the addresses of the upper links disappear.
    $r = @{ Certs = New-Object Collections.ArrayList; Subjects = New-Object Collections.ArrayList; CaCerts = New-Object Collections.ArrayList; Sources = New-Object Collections.ArrayList; Incomplete = 0 }
    foreach ($name in @($Stores)) {
        if (-not $name) { continue }
        $s = New-Object Security.Cryptography.X509Certificates.X509Store($name, [Security.Cryptography.X509Certificates.StoreLocation]$Location)
        try {
            $s.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
            $certs = @($s.Certificates)
            foreach ($x in $certs) {
                [void]$r.Certs.Add($x)
                if (Test-PkiCaCertificate $x) {
                    # Only the CN goes out: without one the subject DN could carry an e-mail or SNILS.
                    $cn = Get-PkiCommonName $x.Subject; if ($cn -eq $x.Subject) { $cn = '?' }
                    [void]$r.CaCerts.Add([ordered]@{ store = $name; ca = $cn; id = (Get-PkiCertId $x)
                        not_after = $x.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd') })
                } else { [void]$r.Subjects.Add($x) }
            }
            [void]$r.Sources.Add([ordered]@{ name = "$prefix$name"; state = 0; certs = $certs.Count; reason = 'VALID'; action = 'NONE' })
        } catch {
            $reason = if ($_.Exception -is [UnauthorizedAccessException] -or $_.Exception.Message -match '(?i)access|denied') { 'ACCESS_DENIED' } else { 'SOURCE_NOT_VISIBLE' }
            $d = Get-PkiSourceDiagnostic $reason
            [void]$r.Sources.Add([ordered]@{ name = "$prefix$name"; state = 1; certs = 0; reason = $d.Reason; action = $d.Action })
            $r.Incomplete++
        } finally { $s.Close() }
    }
    $r
}

# ---------------------------------------------------------------- CryptoPro containers

function Find-PkiCsptest {
    foreach ($root in @($env:ProgramFiles, [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'))) {
        if (-not $root) { continue }
        $candidate = Join-Path $root 'Crypto Pro\CSP\csptest.exe'
        if ([IO.File]::Exists($candidate)) { return $candidate }
    }
    $null
}

# A container name from csptest output is data written by users. The part after \\.\<reader>\ may hold quotes,
# spaces and Cyrillic; a backslash or a control character is refused.
function Test-PkiContainerName {
    param([string]$Name)
    [bool]($Name -cmatch '^\\\\\.\\[^\\\x00-\x1F]+\\[^\\\x00-\x1F]+\z')
}

# One command-line argument by the CommandLineToArgvW rules: backslashes before a quote and at the end are
# doubled, a quote is escaped. Without this a name starting with a quote right after the reader's backslash would
# end the argument early and pass its own arguments (-expcert, -sec_descr) to a SYSTEM process.
function ConvertTo-PkiArgument {
    param([string]$Value)
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append([char]34)
    $slashes = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq [char]92) { $slashes++; continue }
        if ($ch -eq [char]34) { [void]$sb.Append([char]92, 2 * $slashes + 1); [void]$sb.Append([char]34); $slashes = 0; continue }
        if ($slashes -gt 0) { [void]$sb.Append([char]92, $slashes); $slashes = 0 }
        [void]$sb.Append($ch)
    }
    [void]$sb.Append([char]92, 2 * $slashes)
    [void]$sb.Append([char]34)
    $sb.ToString()
}

function Invoke-PkiProcess {
    param([string]$Path, [string]$Arguments, [int]$TimeoutMs, [Text.Encoding]$Encoding = $null)
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $Path
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.WorkingDirectory = [IO.Path]::GetTempPath()
    if ($null -ne $Encoding) { $psi.StandardOutputEncoding = $Encoding }
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    [void]$p.StandardError.ReadToEndAsync()
    $r = @{ TimedOut = $false; ExitCode = $null; Stdout = ''; StdoutComplete = $false }
    if (-not $p.WaitForExit($TimeoutMs)) {
        try { $p.Kill() } catch { }
        $r.TimedOut = $true
        return $r
    }
    $r.ExitCode = $p.ExitCode
    if ($out.Wait(2000)) { $r.Stdout = $out.Result; $r.StdoutComplete = $true }
    $r
}

# Certificate of one container through csptest; the export file is created in the protected cache directory.
function Export-PkiContainerCertificate {
    param([string]$CsptestPath, [string]$Name, [string]$OutDir, [int]$TimeoutMs)
    # A container holding keys alone is a normal state, not an unread object (measured 18.09.2026: 6 of 10
    # containers on a live host). NoCertificate is claimed only when every attempt ended with a code that means
    # "nothing here" and at least one of them was the explicit "no certificate": a timeout or any other code
    # stays "could not be read" and raises Incomplete, so a locked token is still visible.
    $noCert = $true
    $saidNoCertificate = $false
    foreach ($keyType in 'exchange', 'signature') {
        $file = Join-Path $OutDir ('export-' + [guid]::NewGuid().ToString('N') + '.cer')
        try {
            $arguments = '-keyset -keytype {0} -container {1} -expcert {2}' -f $keyType, (ConvertTo-PkiArgument $Name), (ConvertTo-PkiArgument $file)
            $p = Invoke-PkiProcess -Path $CsptestPath -Arguments $arguments -TimeoutMs $TimeoutMs
            if ($p.TimedOut) { return @{ Cert = $null; TimedOut = $true; NoCertificate = $false } }
            if ([IO.File]::Exists($file)) {
                return @{ Cert = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [IO.File]::ReadAllBytes($file))); TimedOut = $false; NoCertificate = $false }
            }
            if ($p.ExitCode -eq $script:PkiScardNoCertificate) { $saidNoCertificate = $true }
            elseif ($p.ExitCode -ne $script:PkiNteKeysetNotDef) { $noCert = $false }
        } catch {
            $noCert = $false
        } finally {
            try { [IO.File]::Delete($file) } catch { }
        }
    }
    @{ Cert = $null; TimedOut = $false; NoCertificate = ($noCert -and $saidNoCertificate) }
}

$script:PkiCacheSids = @('S-1-5-18', 'S-1-5-32-544')
# Owner of a new cache directory. Manual mode run by a user sets it and $script:PkiCacheSids to that user (a
# non-admin cannot make Administrators the owner) and keeps its cache under its own profile.
$script:PkiCacheOwner = 'S-1-5-32-544'
# A container certificate is extracted again when its cache entry is older than this; manual mode uses 0.
$script:PkiCacheMaxAgeHours = 24

function Test-PkiCacheDirTrusted {
    param([string]$Path)
    $info = New-Object IO.DirectoryInfo $Path
    if (-not $info.Exists -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
    $acl = $info.GetAccessControl()
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $foreign = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $script:PkiCacheSids -notcontains $_.IdentityReference.Value })
    $acl.AreAccessRulesProtected -and $script:PkiCacheSids -contains $owner -and $foreign.Count -eq 0
}

# The cache holds certificates with full names, so only SYSTEM and Administrators may reach it. Anything else at
# the path (any user may create folders and junctions in ProgramData) is not repaired in place: an ACL change or a
# cleanup would follow a junction or a hard link to its target. It is renamed aside (a rename moves the junction
# itself) and a new directory is created with the ACL. Returns $true when something was set aside.
function Initialize-PkiCacheDir {
    param([string]$Path)
    $aside = $false
    if ([IO.Directory]::Exists($Path) -or [IO.File]::Exists($Path)) {
        if (Test-PkiCacheDirTrusted $Path) { return $false }
        $target = $Path + '.untrusted-' + [guid]::NewGuid().ToString('N')
        if ([IO.Directory]::Exists($Path)) { [IO.Directory]::Move($Path, $target) } else { [IO.File]::Move($Path, $target) }
        $aside = $true
    }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier $script:PkiCacheOwner))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $script:PkiCacheSids) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    }
    [void][IO.Directory]::CreateDirectory($Path, $acl)
    # Something planted again between the rename and the creation is not used.
    if (-not (Test-PkiCacheDirTrusted $Path)) { throw "cache directory $Path is not protected" }
    $aside
}

function Get-PkiCache {
    param([string]$Dir)
    $cache = @{ v = 1; containers = @{}; crl_issuers = @{} }
    $file = Join-Path $Dir 'cache.json'
    if (-not [IO.File]::Exists($file)) { return $cache }
    try {
        $j = [IO.File]::ReadAllText($file) | ConvertFrom-Json
        foreach ($p in @($j.containers.PSObject.Properties)) { $cache.containers[$p.Name] = @{ extracted_utc = [string]$p.Value.extracted_utc; not_after = [string]$p.Value.not_after; cert = [string]$p.Value.cert } }
        foreach ($p in @($j.crl_issuers.PSObject.Properties)) { $cache.crl_issuers[$p.Name] = @{ issuer = [string]$p.Value.issuer; aki = [string]$p.Value.aki } }
    } catch { }
    $cache
}

function Save-PkiCache {
    param([string]$Dir, $Cache, [string]$FileName = 'cache.json', [int]$MaxChars = 0)
    $json = ConvertTo-Json -InputObject $Cache -Depth 5 -Compress
    if ($MaxChars -and $json.Length -ge $MaxChars) { return }
    $file = Join-Path $Dir $FileName
    $tmp = Join-Path $Dir ('cache-' + [guid]::NewGuid().ToString('N') + '.tmp')
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding $false))
    if ([IO.File]::Exists($file)) { [IO.File]::Replace($tmp, $file, [NullString]::Value) } else { [IO.File]::Move($tmp, $file) }
}

# A certificate from a cache entry, or $null when the entry does not decode.
function ConvertFrom-PkiCachedCert {
    param($Entry)
    try { New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String($Entry.cert)) } catch { $null }
}

function Get-PkiNameKey {
    param([string]$Name)
    ConvertTo-PkiHex ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($Name)))
}

# Certificates of the containers visible to this account. csptest runs only for a new name, an entry older than a
# day, or a certificate that expired after it was cached. After the first extraction that hits its limit the rest
# of the pass uses the cache only, and the discovery share of the pass deadline is never exceeded.
function Get-PkiContainerCertificates {
    param([string]$CsptestPath, [string]$CacheDir, [int]$CsptestMs = $script:PkiBudget.CsptestMs, [int]$BudgetMs = $script:PkiBudget.DiscoveryMs, [switch]$ReadOnlyCache)
    $r = @{ Certs = New-Object Collections.ArrayList; Source = [ordered]@{ name = 'containers'; state = 0; certs = 0; reason = 'VALID'; action = 'NONE' }; Incomplete = 0 }
    if (-not $CsptestPath -or -not [IO.File]::Exists($CsptestPath)) { $d = Get-PkiSourceDiagnostic 'CSP_NOT_INSTALLED'; $r.Source.state = 1; $r.Source.reason = $d.Reason; $r.Source.action = $d.Action; $r.Incomplete = 1; return $r }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { [void](Initialize-PkiCacheDir $CacheDir) } catch { $d = Get-PkiSourceDiagnostic 'CACHE_FAILURE'; $r.Source.state = 1; $r.Source.reason = $d.Reason; $r.Source.action = $d.Action; $r.Incomplete = 1; return $r }
    $cache = Get-PkiCache $CacheDir
    $enum = Invoke-PkiProcess -Path $CsptestPath -Arguments '-keyset -enum_cont -fqcn -verifycontext' -TimeoutMs ([Math]::Min($CsptestMs, $BudgetMs)) -Encoding ([Text.Encoding]::GetEncoding(866))
    # A timeout, a non-zero exit or output not read in time leaves the set unknown (the exit code on a host without
    # containers is not measured): listed names are served, and every other cached certificate stays in the list and
    # in the cache rather than silently shrinking the addresses.
    $complete = -not $enum.TimedOut -and $enum.ExitCode -eq 0 -and $enum.StdoutComplete
    if (-not $complete) {
        $r.Source.state = 1
        $reason = if ($enum.TimedOut) { 'ENUM_TIMEOUT' } elseif ($enum.ExitCode -ne 0) { 'ENUM_EXIT_NONZERO' } else { 'SOURCE_NOT_VISIBLE' }
        $d = Get-PkiSourceDiagnostic $reason; $r.Source.reason = $d.Reason; $r.Source.action = $d.Action
        $r.Incomplete++
    }
    $names = @($enum.Stdout -split "`r?`n" | Where-Object { $_.StartsWith('\\.\') })
    $now = [datetime]::UtcNow
    $hung = $false
    $keep = @{}
    foreach ($name in $names) {
        if (-not (Test-PkiContainerName $name)) { $r.Incomplete++; continue }
        $key = Get-PkiNameKey $name
        $keep[$key] = $true
        $need = $true
        if ($cache.containers.ContainsKey($key)) {
            $entry = $cache.containers[$key]
            $extracted = [datetime]::Parse($entry.extracted_utc, [Globalization.CultureInfo]::InvariantCulture).ToUniversalTime()
            $notAfter = [datetime]::Parse($entry.not_after, [Globalization.CultureInfo]::InvariantCulture).ToUniversalTime()
            $need = ($extracted -lt $now.AddHours(-$script:PkiCacheMaxAgeHours)) -or ($notAfter -lt $now -and $notAfter -gt $extracted)
        }
        $cert = $null
        if ($need) {
            if ($hung -or $sw.ElapsedMilliseconds -ge $BudgetMs) { $r.Incomplete++ }
            else {
                $limit = [Math]::Min($CsptestMs, $BudgetMs - [int]$sw.ElapsedMilliseconds)
                $x = Export-PkiContainerCertificate -CsptestPath $CsptestPath -Name $name -OutDir $CacheDir -TimeoutMs $limit
                if ($x.TimedOut) { $hung = $true; $r.Incomplete++ }
                # A container that no longer holds a certificate must not keep serving the one it had.
                elseif ($x.NoCertificate) { [void]$cache.containers.Remove($key) }
                elseif ($null -eq $x.Cert) { $r.Incomplete++ }
                else {
                    $cert = $x.Cert
                    $cache.containers[$key] = @{ extracted_utc = $now.ToString('o'); not_after = $cert.NotAfter.ToUniversalTime().ToString('o'); cert = [Convert]::ToBase64String($cert.RawData) }
                }
            }
        }
        if ($null -eq $cert -and $cache.containers.ContainsKey($key)) {
            $cert = ConvertFrom-PkiCachedCert $cache.containers[$key]
        }
        if ($null -ne $cert) { [void]$r.Certs.Add($cert) }
    }
    foreach ($k in @($cache.containers.Keys)) {
        if ($keep.ContainsKey($k)) { continue }
        if ($complete) { $cache.containers.Remove($k); continue }
        $cached = ConvertFrom-PkiCachedCert $cache.containers[$k]
        if ($null -ne $cached) { [void]$r.Certs.Add($cached) }
    }
    if (-not $ReadOnlyCache) { Save-PkiCache $CacheDir $cache }
    $r.Source.certs = $r.Certs.Count
    $r
}

# ---------------------------------------------------------------- local CRLs (machine CA store)

$script:PkiCrlStoreType = @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
namespace EdoPki {
    public static class CrlStore {
        [StructLayout(LayoutKind.Sequential)] struct CRL_CONTEXT { public uint Encoding; public IntPtr Data; public uint Size; public IntPtr Info; public IntPtr Store; }
        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CertOpenStore(IntPtr prov, uint enc, IntPtr hp, uint flags, string para);
        [DllImport("crypt32.dll", SetLastError = true)] static extern IntPtr CertEnumCRLsInStore(IntPtr store, IntPtr prev);
        [DllImport("crypt32.dll")] public static extern bool CertCloseStore(IntPtr store, uint flags);
        [DllImport("crypt32.dll")] static extern IntPtr CertCreateCRLContext(uint encoding, byte[] data, uint size);
        [DllImport("crypt32.dll")] static extern bool CertFreeCRLContext(IntPtr crl);
        [DllImport("crypt32.dll", SetLastError = true)] static extern bool CryptVerifyCertificateSignatureEx(
            IntPtr provider, uint encoding, uint subjectType, IntPtr subject, uint issuerType, IntPtr issuer, uint flags, IntPtr extra);

        public static int[] Verify(byte[] bytes, IntPtr[] issuers) {
            var results = new int[issuers.Length];
            var crl = CertCreateCRLContext(1, bytes, (uint)bytes.Length);
            if (crl == IntPtr.Zero) return null;
            try {
                for (int i = 0; i < issuers.Length; i++) {
                    results[i] = CryptVerifyCertificateSignatureEx(IntPtr.Zero, 1, 3, crl, 2, issuers[i], 0, IntPtr.Zero)
                        ? 0 : Marshal.GetLastWin32Error();
                }
                return results;
            } finally { CertFreeCRLContext(crl); }
        }
        // CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG
        public static IntPtr OpenMachine(string name) {
            IntPtr s = CertOpenStore((IntPtr)10, 0, IntPtr.Zero, 0x20000 | 0x8000 | 0x4000, name);
            if (s == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            return s;
        }
        // Only the head and the tail of every CRL are copied: the FNS list is 52 MB.
        public static List<byte[][]> Read(IntPtr store, int head, int tail) {
            var list = new List<byte[][]>(); IntPtr p = IntPtr.Zero;
            while ((p = CertEnumCRLsInStore(store, p)) != IntPtr.Zero) {
                var c = (CRL_CONTEXT)Marshal.PtrToStructure(p, typeof(CRL_CONTEXT));
                int size = (int)c.Size, h = Math.Min(head, size), t = Math.Min(tail, size);
                var hb = new byte[h]; Marshal.Copy(c.Data, hb, 0, h);
                var tb = new byte[t]; Marshal.Copy(new IntPtr(c.Data.ToInt64() + size - t), tb, 0, t);
                list.Add(new byte[][] { hb, tb });
            }
            return list;
        }
    }
}
'@

function Read-PkiCrlScope {
    param([byte[]]$Bytes)
    $head = Read-PkiCrlHead $Bytes
    if (-not $head -or $head.Total -ne $Bytes.Length -or -not $head.NextUpdate) { throw 'Invalid complete CRL' }
    $outer = Read-PkiTlv $Bytes 0
    $tbs = Read-PkiTlv $Bytes $outer.Val
    $children = @(Get-PkiChildren $Bytes $tbs)
    $scope = @{ Issuer = $head.Issuer; Aki = ''; ThisUpdate = $head.ThisUpdate; NextUpdate = $head.NextUpdate
        Names = @(); Named = $false; Other = $false; RestrictedTo = ''; Reasons = $script:PkiAllCrlReasons; Unsupported = $false }
    if ($children[-1].Tag -ne 0xA0) { return $scope }
    $exts = Read-PkiTlv $Bytes $children[-1].Val
    foreach ($extension in (Get-PkiChildren $Bytes $exts)) {
        $parts = @(Get-PkiChildren $Bytes $extension)
        $oid = ConvertFrom-PkiOid $Bytes $parts[0]
        if ($oid -eq '2.5.29.27') { $scope.Unsupported = $true; continue }
        if ($oid -eq '2.5.29.35') {
            $aki = Read-PkiTlv $Bytes $parts[-1].Val
            $id = Get-PkiChildren $Bytes $aki | Where-Object { $_.Tag -eq 0x80 } | Select-Object -First 1
            if ($id) { $scope.Aki = ConvertTo-PkiHex (Get-PkiValue $Bytes $id) }
        }
        if ($oid -ne '2.5.29.28') {
            if ($parts.Count -eq 3 -and $oid -notin '2.5.29.20','2.5.29.35') { $scope.Unsupported = $true }
            continue
        }
        $idp = Read-PkiTlv $Bytes $parts[-1].Val
        foreach ($field in (Get-PkiChildren $Bytes $idp)) {
            switch ($field.Tag) {
                0xA0 { $names = Get-PkiCrlNames $Bytes $field; $scope.Named = $true; $scope.Names = $names.Names; $scope.Other = $names.Other }
                0x81 { if ($Bytes[$field.Val]) { $scope.RestrictedTo = 'user' } }
                0x82 { if ($Bytes[$field.Val]) { $scope.RestrictedTo = 'ca' } }
                0x83 { $scope.Reasons = Read-PkiCrlReasons $Bytes $field }
                0x84 { if ($Bytes[$field.Val]) { $scope.Unsupported = $true } }
                0x85 { if ($Bytes[$field.Val]) { $scope.RestrictedTo = 'attribute' } }
                default { $scope.Unsupported = $true }
            }
        }
    }
    $scope
}

# Positive values are the reasons covered, zero is proven inapplicable, and -1 is undecidable.
function Get-PkiCrlPointCoverage {
    param($Scope, $Point, [bool]$IsCa, [datetime]$Now)
    if (([datetime]$Scope.NextUpdate).ToUniversalTime() -le $Now -or ([datetime]$Scope.ThisUpdate).ToUniversalTime() -gt $Now) { return 0 }
    if ($Scope.Unsupported -or $Point.Indirect) { return -1 }
    if ($Scope.RestrictedTo -eq 'attribute' -or ($IsCa -and $Scope.RestrictedTo -eq 'user') -or
        (-not $IsCa -and $Scope.RestrictedTo -eq 'ca')) { return 0 }
    if ($Scope.Named) {
        $match = @($Scope.Names | Where-Object { $Point.Names -ccontains $_ }).Count -gt 0
        if (-not $match) {
            if ($Scope.Other -or $Point.Other) { return -1 }
            return 0
        }
    }
    $Scope.Reasons -band $Point.Reasons
}

function Test-PkiStrongETag {
    param([string]$Value)
    $Value -cmatch '^"[\x21\x23-\x7E]{0,252}"\z'
}

function Get-PkiNetworkCrl {
    param([string]$Url, [object[]]$Issuers, $Cached)
    $now = [datetime]::UtcNow
    $tag = ''; $validatorUrl = ''
    try {
        if ($Cached -and (Test-PkiStrongETag $Cached.ETag) -and (([datetime]$Cached.Scope.ThisUpdate).ToUniversalTime() -le $now) -and
            (([datetime]$Cached.Scope.NextUpdate).ToUniversalTime() -gt $now) -and
            @($Issuers | Where-Object { $Cached.SignerStates.PSObject.Properties[$_.Thumbprint] -eq $null }).Count -eq 0) {
            $validatorUrl = $Cached.FinalUrl
            $tag = $Cached.ETag
        }
    } catch { }
    $http = Invoke-PkiHttp -Url $Url -FullCrl -ETag $tag -ValidatorUrl $validatorUrl -MaxBytes 64MB -TimeoutMs 300000
    if ($http.Http -eq 304) {
        if ($http.Conditional -and $http.ETag -ceq $tag -and $http.FinalUrl -ceq $validatorUrl) {
            return @{ Status = 0; Reason = ''; Record = $Cached }
        }
        $http = Invoke-PkiHttp -Url $Url -FullCrl -MaxBytes 64MB -TimeoutMs 300000
    }
    if ($http.State -ne 0 -or $http.Http -ne 200) {
        if ($http.State -eq 90 -or $http.State -eq 1 -or $http.Http -in 200,304) {
            return @{ Status = 2; Reason = 'не удалось получить полный список'; Record = $null }
        }
        $reason = if ($http.Http -ge 100) { 'HTTP ' + $http.Http } else { $http.Error }
        return @{ Status = 1; Reason = $reason; Record = $null }
    }
    try { $scope = Read-PkiCrlScope $http.Bytes }
    catch { return @{ Status = 1; Reason = 'некорректный CRL'; Record = $null } }
    if ($scope.Unsupported) { return @{ Status = 2; Reason = 'неподдерживаемый формат CRL'; Record = $null } }
    if (Test-PkiPassExpired) { return @{ Status = 2; Reason = 'исчерпан бюджет проверки'; Record = $null } }
    $states = [ordered]@{}
    foreach ($issuer in $Issuers) { $states[$issuer.Thumbprint] = 1 }
    $matching = @($Issuers | Where-Object {
        $ski = Get-PkiSki $_
        $_.Subject -eq $scope.Issuer -and (-not $scope.Aki -or -not $ski -or $ski -eq $scope.Aki)
    })
    if ($matching.Count) {
        try {
            if (-not ('EdoPki.CrlStore' -as [type])) { Add-Type -TypeDefinition $script:PkiCrlStoreType }
            $codes = [EdoPki.CrlStore]::Verify($http.Bytes, [IntPtr[]]@($matching | ForEach-Object { $_.Handle }))
            if ($null -eq $codes) { return @{ Status = 1; Reason = 'некорректный CRL'; Record = $null } }
            for ($i = 0; $i -lt $matching.Count; $i++) {
                $states[$matching[$i].Thumbprint] = switch ($codes[$i]) {
                    0 { 0 }
                    -2146893818 { 1 } # NTE_BAD_SIGNATURE
                    default { 2 }
                }
            }
        } catch { return @{ Status = 2; Reason = 'проверка подписи CRL недоступна'; Record = $null } }
    }
    $record = [pscustomobject]@{ ETag = $http.ETag; FinalUrl = $http.FinalUrl; Scope = $scope; SignerStates = [pscustomobject]$states }
    @{ Status = 0; Reason = ''; Record = $record }
}

function Get-PkiCrlTargetState {
    param($Target, $ByUrl, [datetime]$Now)
    if (-not $Target.Trusted -or $null -eq $Target.Issuer) {
        return @{ Availability = 2; Redundancy = 2; Diagnostic = "$($Target.Id): не подтверждён путь к издателю" }
    }
    $usage = $Target.Issuer.Extensions['2.5.29.15']
    if ($usage -and -not ($usage.KeyUsages -band [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign)) {
        return @{ Availability = 1; Redundancy = 0; Diagnostic = "$($Target.Id): у ключа издателя нет cRLSign" }
    }
    $isCa = Test-PkiCaCertificate $Target.Cert
    $covered = 0; $uncertain = 0
    $failures = New-Object Collections.Generic.List[string]
    $unknowns = New-Object Collections.Generic.List[string]
    foreach ($point in $Target.Points) {
        foreach ($url in $point.Urls) {
            $probe = if ($ByUrl.ContainsKey($url)) { $ByUrl[$url] } else { $null }
            $reason = 'адрес пропущен или не поддерживается'
            $mask = -1
            if ($null -ne $probe) {
                $reason = $probe.Reason
                if ($probe.Status -eq 1) { $mask = 0 }
                elseif ($probe.Status -eq 0 -and $point.Indirect) { $reason = 'косвенный CRL не поддерживается' }
                elseif ($probe.Status -eq 0) {
                    $signer = $probe.Record.SignerStates.PSObject.Properties[$Target.Issuer.Thumbprint]
                    if ($signer -and $signer.Value -eq 0) {
                        $mask = Get-PkiCrlPointCoverage $probe.Record.Scope $point $isCa $Now
                        $reason = if ($mask -eq 0) { 'срок или область CRL не подходят' } else { 'область CRL не определена' }
                    } elseif ($signer -and $signer.Value -eq 1) { $mask = 0; $reason = 'издатель или подпись CRL не совпадают' }
                    else { $reason = 'подпись CRL не проверена' }
                }
            }
            if ($mask -eq -1) {
                $uncertain = $uncertain -bor $point.Reasons
                if ($unknowns.Count -lt 2) { $unknowns.Add("$url ($reason)") }
            }
            elseif ($mask -eq 0) { if ($failures.Count -lt 2) { $failures.Add("$url ($reason)") } }
            else { $covered = $covered -bor $mask }
        }
    }
    if ($covered -eq $script:PkiAllCrlReasons) {
        $a = 0
        $r = if ($failures.Count) { 1 } elseif ($unknowns.Count) { 2 } else { 0 }
    } elseif (($covered -bor $uncertain) -eq $script:PkiAllCrlReasons) { $a = 2; $r = 2 }
    else { $a = 1; $r = 0 }
    $details = $failures.ToArray() + $unknowns.ToArray()
    if ($a -eq 1 -and $details.Count -eq 0) { $details = @('списки покрывают только часть причин отзыва') }
    @{ Availability = $a; Redundancy = $r; Diagnostic = if ($details.Count) { "$($Target.Id): " + ($details -join ', ') } else { '' } }
}

function Invoke-PkiCrlCoverage {
    param($Targets, [bool]$Complete, [string]$CacheDir)
    $issuingByUrl = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($target in $Targets.Values) {
        foreach ($url in ($target.Points | ForEach-Object { $_.Urls })) {
            if (-not (Test-PkiUrl $url)) { continue }
            if (-not $issuingByUrl.ContainsKey($url)) { $issuingByUrl[$url] = @{} }
            if ($target.Trusted -and $target.Issuer) { $issuingByUrl[$url][$target.Issuer.Thumbprint] = $target.Issuer }
        }
    }
    $lock = $null; $cache = $null
    $fileName = 'crl-coverage.json'
    if ($issuingByUrl.Count) {
        try { [void](Initialize-PkiCacheDir $CacheDir); $trustedCache = $true }
        catch { $trustedCache = $false }
        if ($trustedCache) {
            try { $lock = [IO.File]::Open((Join-Path $CacheDir 'crl-coverage.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
            catch { return @{ availability = 2; redundancy = 2; diagnostic = 'кэш сетевой проверки CRL занят или недоступен' } }
            $path = Join-Path $CacheDir $fileName
            try {
                if ([IO.File]::Exists($path) -and (Get-Item -LiteralPath $path).Length -le 1MB) { $cache = [IO.File]::ReadAllText($path) | ConvertFrom-Json }
            } catch { }
        }
    }
    try {
        $byUrl = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        $next = [ordered]@{}
        [string[]]$urls = @($issuingByUrl.Keys)
        [Array]::Sort($urls, [StringComparer]::Ordinal)
        $cursor = if ($cache -and $cache.PSObject.Properties['next_url']) { [Array]::IndexOf($urls, [string]$cache.next_url) } else { -1 }
        if ($cursor -gt 0) { $urls = $urls[$cursor..($urls.Count - 1)] + $urls[0..($cursor - 1)] }
        $nextUrl = ''
        foreach ($url in $urls) {
            $issuers = @($issuingByUrl[$url].Values)
            if (-not $issuers.Count) { continue }
            $key = Get-PkiNameKey $url
            $cached = if ($cache -and $cache.v -eq 1 -and $cache.entries -and $cache.entries.PSObject.Properties[$key]) {
                $cache.entries.PSObject.Properties[$key].Value
            } else { $null }
            $record = $cached
            if (-not (Test-PkiPassExpired)) {
                $probe = Get-PkiNetworkCrl $url $issuers $cached
                $byUrl[$url] = $probe
                if ($probe.Record) { $record = $probe.Record }
            } elseif (-not $nextUrl) { $nextUrl = $url }
            try {
                if ($record -and (Test-PkiStrongETag $record.ETag) -and
                    @($record.SignerStates.PSObject.Properties | Where-Object { $_.Value -eq 0 }).Count) { $next[$key] = $record }
            } catch { }
        }
        if ($lock) {
            try { Save-PkiCache $CacheDir @{ v = 1; entries = $next; next_url = $nextUrl } $fileName -MaxChars 1MB } catch { }
        }
    } finally { if ($lock) { $lock.Dispose() } }
    $now = [datetime]::UtcNow
    $states = @($Targets.Values | ForEach-Object { Get-PkiCrlTargetState $_ $byUrl $now })
    $summary = @{ availability = 0; redundancy = 0; diagnostic = '' }
    foreach ($key in 'availability','redundancy') {
        if (@($states | Where-Object { $_[$key] -eq 1 }).Count) { $summary[$key] = 1 }
        elseif (-not $Complete -or @($states | Where-Object { $_[$key] -eq 2 }).Count) { $summary[$key] = 2 }
        elseif (-not $states.Count) { $summary[$key] = 3 }
    }
    $details = @($states | Where-Object { $_.Diagnostic } | Select-Object -First 6 | ForEach-Object { $_.Diagnostic })
    if (-not $Complete) { $details = @('обнаружение сертификатов неполное') + $details }
    $summary.diagnostic = $details -join '; '
    $summary
}

function Read-PkiLocalCrls {
    param([IntPtr]$StoreHandle = [IntPtr]::Zero)
    if (-not ('EdoPki.CrlStore' -as [type])) { Add-Type -TypeDefinition $script:PkiCrlStoreType }
    $own = $StoreHandle -eq [IntPtr]::Zero
    if ($own) { $StoreHandle = [EdoPki.CrlStore]::OpenMachine('CA') }
    try {
        foreach ($pair in [EdoPki.CrlStore]::Read($StoreHandle, 16384, 4096)) {
            $h = Read-PkiCrlHead $pair[0]
            if ($null -eq $h) { continue }
            $aki = Find-PkiCrlAki $pair[1]
            if (-not $aki) { $aki = Find-PkiCrlAki $pair[0] }
            @{ Issuer = $h.Issuer; Aki = $aki; ThisUpdate = $h.ThisUpdate; NextUpdate = $h.NextUpdate }
        }
    } finally {
        if ($own) { [void][EdoPki.CrlStore]::CertCloseStore($StoreHandle, 0) }
    }
}

# One row per needed CA: 0 a valid list, 1 no list, 2 the newest matching list expired. Matched by AKI (an old
# list of the same name but another key does not count), by issuer name only for a link without AKI.
function Get-PkiLocalCheck {
    param($Cas, [object[]]$Crls, [object[]]$NetworkRows = @(), [datetime]$Now = [datetime]::UtcNow)
    $networkByUrl = @{}
    foreach ($networkRow in @($NetworkRows)) {
        if (-not $networkByUrl.ContainsKey($networkRow.url)) { $networkByUrl[$networkRow.url] = New-Object Collections.ArrayList }
        [void]$networkByUrl[$networkRow.url].Add($networkRow)
    }
    foreach ($key in @($Cas.Keys)) {
        $ca = $Cas[$key]
        $matching = @($Crls | Where-Object { if ($ca.Aki) { $_.Aki -eq $ca.Aki } else { $_.Issuer -eq $ca.Issuer } })
        $best = $null
        foreach ($c in $matching) { if ($null -eq $best -or ($null -ne $c.NextUpdate -and ($null -eq $best.NextUpdate -or $c.NextUpdate -gt $best.NextUpdate))) { $best = $c } }
        $row = [ordered]@{ ca = $ca.Ca; aki = $key; state = 1; hours_left = -1; pct_left = -1; source = if ($ca.Source) { $ca.Source } else { 'UNKNOWN' }; crl_count = @($matching).Count; reason = 'MISSING_CRL'; action = 'INSTALL_CRL'; network_reason = ''; endpoint = ''; diagnostic = '' }
        if ($null -ne $best) {
            $row.state = 0
            $row.reason = 'VALID'; $row.action = 'NONE'
            if ($null -ne $best.NextUpdate) {
                $left = ($best.NextUpdate - $Now).TotalHours
                $period = ($best.NextUpdate - $best.ThisUpdate).TotalHours
                $row.hours_left = [Math]::Round($left, 1)
                if ($period -gt 0) { $row.pct_left = [Math]::Round(100 * $left / $period, 1) }
                if ($left -lt 0) { $row.state = 2; $row.reason = 'EXPIRED_CRL'; $row.action = 'REFRESH_CRL' }
            }
        }
        $cdpUrls = if ($ca.CdpUrls) { @($ca.CdpUrls) } else { @() }
        $network = @($cdpUrls | ForEach-Object { if ($networkByUrl.ContainsKey($_)) { $networkByUrl[$_] } } | ForEach-Object { $_ })
        if ($row.state -eq 1 -and $network.Count -gt 0) {
            $fresh = @($network | Where-Object { $_.state -ne 90 })
            if ($fresh.Count -eq $network.Count) {
                $states = @($fresh | ForEach-Object { [int]$_.state })
                $same = @($states | Select-Object -Unique).Count -eq 1
                if ($same -and $states[0] -eq 10) { $row.network_reason = 'CDP_DNS_FAIL'; $row.endpoint = $fresh[0].url; $row.action = 'FIX_DNS_OR_INSTALL_CRL' }
                elseif ($same -and $states[0] -in @(20, 22, 23, 24)) { $row.network_reason = 'CDP_NETWORK_FAIL'; $row.endpoint = $fresh[0].url; $row.action = 'CHECK_NETWORK_OR_INSTALL_CRL' }
            }
        }
        Set-PkiRowDiagnostic $row -PreserveReason
    }
}

# ---------------------------------------------------------------- checks

function Get-PkiCommonName {
    param([string]$Dn)
    if ($Dn -match '(?:^|,\s*)CN=("(?:[^"]|"")*"|[^,]*)') { return $Matches[1].Trim('"') }
    $Dn
}

# A row of a list left unchecked by the pass deadline, in the field order of the output contract.
function New-PkiUncheckedRow {
    param([string]$List, [string]$Url, [string]$Ca = '')
    $row = [ordered]@{}
    foreach ($f in $script:PkiContract[$List]) { if ($f -notin 'skew_s', 'key_days') { $row[$f] = -1 } }
    $row.url = $Url; $row.state = 90; $row.error = $script:PkiNotCheckedText
    if ($row.Contains('ca')) { $row.ca = $Ca }
    if ($row.Contains('reason')) { $row.reason = 'UNKNOWN' }
    if ($row.Contains('action')) { $row.action = 'RETRY_COLLECTOR' }
    if ($row.Contains('source')) { $row.source = 'UNKNOWN' }
    if ($row.Contains('network_reason')) { $row.network_reason = '' }
    if ($row.Contains('endpoint')) { $row.endpoint = '' }
    if ($row.Contains('diagnostic')) { $row.diagnostic = Format-PkiDiagnostic $script:PkiNotCheckedText 'RETRY_COLLECTOR' }
    $row
}

function Test-PkiAkiExpected {
    param($Expected, $Aki)
    $keyed = @($Expected | Where-Object { $_.Aki })
    if ($keyed.Count -eq 0) { return $true }
    [bool](@($keyed | Where-Object { $_.Aki -eq $Aki }).Count)
}

# CRL by address from its head and tail. Returns @{ Row; Learned } where Learned is the issuer and AKI of a list
# from the explicit list.
function Test-PkiCrlAddress {
    param([string]$Url, $Entry, [datetime]$Now = [datetime]::UtcNow)
    $row = [ordered]@{ url = $Url; ca = $Entry.Ca; state = 0; http = -1; ms = -1; hours_left = -1; error = ''; reason = 'VALID'; action = 'NONE' }
    $out = @{ Row = $row; Learned = $null }
    $head = Invoke-PkiHttp -Url $Url -RangeFrom 0 -RangeTo 16383 -MaxBytes 16384
    $dead = @($head.Dead)
    $row.http = $head.Http; $row.ms = $head.Ms; $row.error = $head.Error; $row.state = $head.State
    if ($head.State -ne 0) { $out.Row = Set-PkiRowDiagnostic $row; return $out }
    $h = Read-PkiCrlHead $head.Bytes
    if ($null -eq $h) { $row.state = 40; $row.error = 'по адресу лежит не список отзыва'; $out.Row = Set-PkiRowDiagnostic $row; return $out }
    if ($null -ne $h.NextUpdate) { $row.hours_left = [Math]::Round(($h.NextUpdate - $Now).TotalHours, 1) }
    # A list from the explicit list is named by its issuer once parsed; until then by the host of its address.
    if ($Entry.Explicit) { $row.ca = Get-PkiCommonName $h.Issuer }
    $expired = $null -ne $h.NextUpdate -and $h.NextUpdate -lt $Now
    if ($head.Http -eq 200 -and $head.More) {
        # The head alone proves an expired list; the rest of the content stays unchecked.
        if ($expired) { $row.state = 44; $row.error = 'срок действия списка (nextUpdate) истёк' } else { $row.state = 1; $row.error = 'сервер не поддерживает Range: содержимое списка не проверено' }
        $out.Row = Set-PkiRowDiagnostic $row; return $out
    }
    $akiSource = $head.Bytes
    if ($head.Http -eq 206 -and $null -ne $head.Total -and $head.Total -ne $h.Total) { $row.state = 41; $row.error = "размер на сервере $($head.Total) байт, по структуре списка $($h.Total)"; $out.Row = Set-PkiRowDiagnostic $row; return $out }
    if ($head.Http -eq 200 -and $h.Total -ne $head.Bytes.Length) { $row.state = 41; $row.error = "получено $($head.Bytes.Length) байт, по структуре списка $($h.Total)"; $out.Row = Set-PkiRowDiagnostic $row; return $out }
    if ($h.Total -gt $head.Bytes.Length) {
        $tail = Invoke-PkiHttp -Url $Url -Tail 4096 -MaxBytes 4096
        $row.ms += [Math]::Max(0, $tail.Ms)
        $dead += $tail.Dead
        if ($tail.State -ne 0) { $row.state = $tail.State; $row.http = $tail.Http; $row.error = $tail.Error; $out.Row = Set-PkiRowDiagnostic $row; return $out }
        if ($tail.Http -ne 206) {
            # The tail request got the file from its start: there is no end of the list to read the AKI from.
            if ($expired) { $row.state = 44; $row.error = 'срок действия списка (nextUpdate) истёк' } else { $row.state = 1; $row.error = 'сервер не отдаёт конец файла по Range: содержимое списка не проверено' }
            $out.Row = Set-PkiRowDiagnostic $row; return $out
        }
        $akiSource = $tail.Bytes
    }
    $aki = Find-PkiCrlAki $akiSource
    if ($Entry.Explicit) {
        if ($aki) { $out.Learned = @{ Issuer = $h.Issuer; Aki = $aki; Ca = $row.ca } }
    } else {
        if (@($Entry.Expected | Where-Object { $_.Issuer -eq $h.Issuer }).Count -eq 0) { $row.state = 42; $row.error = 'список выпущен не тем УЦ, что указан в сертификате'; $out.Row = Set-PkiRowDiagnostic $row; return $out }
        if (-not (Test-PkiAkiExpected $Entry.Expected $aki)) { $row.state = 43; $row.error = 'список подписан другим ключом УЦ, чем сертификат (AKI не совпадает)'; $out.Row = Set-PkiRowDiagnostic $row; return $out }
    }
    if ($expired) { $row.state = 44; $row.error = 'срок действия списка (nextUpdate) истёк' }
    $out.Row = Set-PkiPartialAddress (Set-PkiRowDiagnostic $row) $dead
    $out
}

function Test-PkiAiaAddress {
    param([string]$Url, $Entry)
    $row = [ordered]@{ url = $Url; ca = $Entry.Ca; state = 0; http = -1; ms = -1; error = ''; reason = 'VALID'; action = 'NONE' }
    $r = Invoke-PkiHttp -Url $Url -MaxBytes 262144
    $row.http = $r.Http; $row.ms = $r.Ms; $row.error = $r.Error; $row.state = $r.State
    if ($r.State -ne 0) { return (Set-PkiRowDiagnostic $row) }
    try {
        if ($r.More) { throw 'too large for a certificate' }
        $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$r.Bytes)
        $ski = Get-PkiSki $cert
    } catch { $row.state = 40; $row.error = 'по адресу лежит не сертификат'; return (Set-PkiRowDiagnostic $row) }
    if (@($Entry.Expected | Where-Object { $_.Issuer -eq $cert.Subject }).Count -eq 0) { $row.state = 42; $row.error = 'по адресу сертификат другого УЦ, не издателя цепочки'; return (Set-PkiRowDiagnostic $row) }
    if (-not (Test-PkiAkiExpected $Entry.Expected $ski)) { $row.state = 43; $row.error = 'по адресу сертификат другого ключа УЦ (SKI не совпадает с AKI)' }
    Set-PkiPartialAddress (Set-PkiRowDiagnostic $row) $r.Dead
}

function New-PkiRandomBytes {
    param([int]$Count)
    $b = [byte[]]::new($Count)
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    , $b
}

function Test-PkiTspService {
    param([string]$Url)
    $row = [ordered]@{ url = $Url; state = 0; http = -1; ms = -1; skew_s = $null; key_days = $null; error = ''; reason = 'VALID'; action = 'NONE'; diagnostic = '' }
    $imprint = New-PkiRandomBytes 32
    $nonce = New-PkiRandomBytes 8
    $nonce[0] = ($nonce[0] -band 0x7F) -bor 0x01
    $sent = [datetime]::UtcNow
    $r = Invoke-PkiHttp -Url $Url -Method POST -Body (New-PkiTspRequest -Imprint $imprint -Nonce $nonce) -ContentType 'application/timestamp-query' -MaxBytes 262144
    $received = $sent.AddMilliseconds($r.Ms)
    $row.http = $r.Http; $row.ms = $r.Ms; $row.error = $r.Error; $row.state = $r.State
    if ($r.State -ne 0) { return (Set-PkiRowDiagnostic $row) }
    try { $t = Read-PkiTspResponse -Bytes $r.Bytes -Imprint $imprint -Nonce $nonce }
    catch { $row.state = 40; $row.error = 'ответ не является штампом времени'; return (Set-PkiRowDiagnostic $row) }
    if ($t.Status -gt 1) {
        $row.state = if ($t.SystemFailure) { 52 } else { 50 }
        $code = 'PKIStatus {0} {1}' -f $t.Status, $script:PkiStatusNames[$t.Status]
        if ($t.FailInfo.Count) { $code += ', failInfo ' + ($t.FailInfo -join ',') }
        $row.error = if ($t.SystemFailure) { "служба сообщила о своей внутренней ошибке ($code)" } else { "служба отказала в штампе ($code)" }
        $said = ConvertTo-PkiPlainText $t.StatusText
        if ($said) { $row.error += ': «' + $said + '»' }
        return (Set-PkiRowDiagnostic $row)
    }
    if (-not $t.EchoOk) { $row.state = 51; $row.error = 'в штампе не наш nonce или хэш'; return (Set-PkiRowDiagnostic $row) }
    # genTime has a 1 s resolution; the middle of the exchange is the fairest local moment to compare with.
    $row.skew_s = [Math]::Round(($sent.AddTicks(($received - $sent).Ticks / 2) - $t.GenTime).TotalSeconds, 1)
    if ($null -ne $t.KeyNotAfter) { $row.key_days = [int][Math]::Floor(($t.KeyNotAfter - [datetime]::UtcNow).TotalDays) }
    $row.error = ''
    Set-PkiPartialAddress $row $r.Dead
}

# ---------------------------------------------------------------- pass

$script:PkiVersion = '1.7.0'

# Positional arguments: network, local, stores, containers, crl_urls, tsp_urls, applicable. Lists are comma-separated.
function Test-PkiArgs {
    param([string[]]$Argv)
    $a = @($Argv)
    # Zabbix drops an empty trailing macro argument; the default is applicable=1.
    if ($a.Count -eq 6) { $a += '1' }
    if ($a.Count -lt 7) { return @{ Error = "invalid arguments: expected 7, got $($a.Count)" } }
    foreach ($i in 0, 1, 3) { if ([string]$a[$i] -cnotmatch '^[01]\z') { return @{ Error = "invalid argument $($i + 1): expected 0 or 1" } } }
    if ([string]$a[6] -cnotmatch '^[01]\z') { return @{ Error = 'invalid argument 7: expected 0 or 1' } }
    $split = { param($s) @([string]$s -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    $stores = @(& $split $a[2])
    foreach ($s in $stores) { if ($s -cnotmatch '^[A-Za-z0-9 ]{1,64}\z') { return @{ Error = 'invalid argument 3: store names use A-Z a-z 0-9 and spaces' } } }
    $crl = @(& $split $a[4])
    $tsp = @(& $split $a[5])
    foreach ($u in @($crl) + @($tsp)) { if (-not (Test-PkiUrl $u)) { return @{ Error = 'invalid argument: addresses must be http:// with A-Z a-z 0-9 . _ / - only' } } }
    @{ Error = $null; Network = $a[0] -eq '1'; Local = $a[1] -eq '1'; Stores = $stores; Containers = $a[3] -eq '1'; CrlUrls = $crl; TspUrls = $tsp; Applicable = $a[6] -eq '1' }
}

function New-PkiErrorResult {
    param([string]$Message, [int]$Ms = -1)
    if ($Message.Length -gt 300) { $Message = $Message.Substring(0, 300) }
    [ordered]@{ v = 1; ver = $script:PkiVersion; ms = $Ms; deadline = 0; error = $Message; incomplete = 0 }
}

function Invoke-PkiCollector {
    param(
        [string[]] $Argv,
        [object[]] $Certificates = @(),
        [object[]] $ExtraStore = @(),
        [string] $CsptestPath = $null,
        [string] $CacheDir = (Join-Path $env:ProgramData 'zabbix-edo-pki-monitor'),
        [IntPtr] $LocalStoreHandle = [IntPtr]::Zero,
        [int] $PassBudgetMs = $script:PkiBudget.PassMs,
        # Manual mode only; the Zabbix call leaves both off, so its output keeps the contract fields.
        [string[]] $UserStores = @(),
        [switch] $IncludeSubjects,
        [switch] $Coverage
    )
    Start-PkiPass -BudgetMs $PassBudgetMs
    $opt = Test-PkiArgs $Argv
    if ($opt.Error) { return New-PkiErrorResult $opt.Error ([int]$script:PkiPass.ElapsedMilliseconds) }
    if ($Coverage -and (-not $opt.Network -or -not $opt.Applicable -or $Argv[8] -ceq '0')) {
        return @{ availability = 3; redundancy = 3; diagnostic = 'сетевая проверка применимости CRL отключена' }
    }
    $now = [datetime]::UtcNow
    $r = [ordered]@{ v = 1; ver = $script:PkiVersion; ms = 0; deadline = 0; error = ''; incomplete = 0; sources_complete = 1; objects = 0; ca_certs = ''; diagnostic = ''; sources = New-Object Collections.ArrayList
        crl = New-Object Collections.ArrayList; aia = New-Object Collections.ArrayList; ocsp = New-Object Collections.ArrayList; certs = New-Object Collections.ArrayList
        local = New-Object Collections.ArrayList; tsp = New-Object Collections.ArrayList }
    # The same object, filled as the pass goes: manual mode shows what was checked when Ctrl+C stops the pass.
    $script:PkiCurrentResult = $r

    # $all goes to the chain builder, $subjects are the certificates whose chains are monitored: a CA certificate
    # kept in a signing store is not a host certificate and must not drag its authority into discovery.
    $all = New-Object Collections.ArrayList
    $subjects = New-Object Collections.ArrayList
    $certificateSources = @{}
    foreach ($c in @($Certificates)) { if ($null -ne $c) { [void]$all.Add($c); [void]$subjects.Add($c); $certificateSources[$c.Thumbprint] = 'ARGUMENT' } }
    $storeKey = @{}
    # User stores first: a certificate present in both the user's and the machine's store is reported as the user's.
    foreach ($set in @(@{ Stores = @($UserStores); Location = 'CurrentUser'; Source = 'USER_STORE' }, @{ Stores = $opt.Stores; Location = 'LocalMachine'; Source = 'STORE' })) {
        if (@($set.Stores).Count -eq 0) { continue }
        $s = Get-PkiStoreCertificates -Stores $set.Stores -Location $set.Location
        foreach ($x in $s.Certs) {
            [void]$all.Add($x); if (-not $certificateSources.ContainsKey($x.Thumbprint)) { $certificateSources[$x.Thumbprint] = $set.Source }
            # Manual mode judges the key link on the store copy: a container copy of the same certificate never has it.
            $storeKey[$x.Thumbprint] = [bool]$storeKey[$x.Thumbprint] -or $x.HasPrivateKey
        }
        foreach ($x in $s.Subjects) { [void]$subjects.Add($x) }
        # The names go into the value itself: the problem then says which certificate to move, and the
        # collector keeps no second list for the template to walk. Five is enough to act on.
        $shown = @($s.CaCerts | Select-Object -First 5 | ForEach-Object { '{0}: {1} ({2}, до {3})' -f $_.store, $_.ca, $_.id, $_.not_after })
        if ($s.CaCerts.Count -gt $shown.Count) { $shown += 'и ещё {0}' -f ($s.CaCerts.Count - $shown.Count) }
        $r.ca_certs = @(@($r.ca_certs) + $shown | Where-Object { $_ }) -join '; '
        foreach ($x in $s.Sources) { [void]$r.sources.Add($x) }
        $r.incomplete += $s.Incomplete
        if ($s.Incomplete -gt 0) { $r.sources_complete = 0 }
    }
    $useCache = -not $Coverage -and ($opt.Containers -or $opt.CrlUrls.Count -gt 0)
    $cache = $null
    if ($useCache) {
        # A cache path a user keeps planted or holds open must not blind the network checks: they run without it.
        try { [void](Initialize-PkiCacheDir $CacheDir) }
        catch { $useCache = $false; $r.sources_complete = 0; $d = Get-PkiSourceDiagnostic 'CACHE_FAILURE'; [void]$r.sources.Add([ordered]@{ name = 'cache'; state = 1; certs = 0; reason = $d.Reason; action = $d.Action }); $r.incomplete++ }
    }
    if ($opt.Containers) {
        if (-not $CsptestPath) { $CsptestPath = Find-PkiCsptest }
        $cc = Get-PkiContainerCertificates -CsptestPath $CsptestPath -CacheDir $CacheDir -ReadOnlyCache:$Coverage
        foreach ($x in $cc.Certs) { [void]$all.Add($x); [void]$subjects.Add($x); $certificateSources[$x.Thumbprint] = 'CONTAINER' }
        [void]$r.sources.Add($cc.Source)
        $r.incomplete += $cc.Incomplete
        if ($cc.Incomplete -gt 0) { $r.sources_complete = 0 }
    }
    $d = Get-PkiDiscovery -Certificates $subjects.ToArray() -ExtraStore (@($ExtraStore) + $all.ToArray()) -ExplicitCrlUrls $opt.CrlUrls -Now $now -CertificateSources $certificateSources
    $r.incomplete += $d.Incomplete
    if ($d.Incomplete -gt 0) { $r.sources_complete = 0 }
    if ($Coverage) { return Invoke-PkiCrlCoverage -Targets $d.CrlTargets -Complete ($r.sources_complete -eq 1) -CacheDir $CacheDir }

    if ($useCache) { $cache = Get-PkiCache $CacheDir }
    if ($opt.Network) {
        $coveredUrls = @($d.CrlTargets.Values | ForEach-Object { $_.Points } | ForEach-Object { $_.Urls })
        foreach ($url in @($d.Crl.Keys)) {
            $x = if (Test-PkiPassExpired) { @{ Row = New-PkiUncheckedRow crl $url $d.Crl[$url].Ca; Learned = $null } }
            else { Test-PkiCrlAddress -Url $url -Entry $d.Crl[$url] -Now $now }
            $x.Row.coverage_managed = [int](($coveredUrls -ccontains $url) -and ($opt.CrlUrls -notcontains $url))
            [void]$r.crl.Add($x.Row)
            if ($null -ne $x.Learned -and $null -ne $cache) { $cache.crl_issuers[$url] = @{ issuer = $x.Learned.Issuer; aki = $x.Learned.Aki } }
        }
        foreach ($url in @($d.Aia.Keys)) {
            if (Test-PkiPassExpired) { [void]$r.aia.Add((New-PkiUncheckedRow aia $url $d.Aia[$url].Ca)); continue }
            [void]$r.aia.Add((Test-PkiAiaAddress -Url $url -Entry $d.Aia[$url]))
        }
        $responders = [ordered]@{}
        foreach ($o in $d.Ocsp) {
            $cert = [ordered]@{ id = $o.Id; ca = $o.Ca; not_after = $o.NotAfter; ocsp = $o.Url; status = -1; source = if ($o.Source) { $o.Source } else { 'UNKNOWN' } }
            [void]$r.certs.Add($cert)
            if ($null -eq $o.Issuer) { $r.incomplete++; continue }
            # A responder that failed on the network is not asked again in this pass: a request per certificate to
            # a silent responder would spend the pass and leave the time-stamping services unchecked.
            if ($responders.Contains($o.Url) -and $responders[$o.Url].state -ge 10 -and $responders[$o.Url].state -le 24) { continue }
            if (Test-PkiPassExpired) { if (-not $responders.Contains($o.Url)) { $responders[$o.Url] = New-PkiUncheckedRow ocsp $o.Url }; $r.deadline = 1; continue }
            $h = Invoke-PkiHttp -Url $o.Url -Method POST -Body (New-PkiOcspRequest -Cert $o.Cert -Issuer $o.Issuer) -ContentType 'application/ocsp-request' -MaxBytes 262144
            $row = [ordered]@{ url = $o.Url; state = $h.State; http = $h.Http; ms = $h.Ms; error = $h.Error }
            if ($h.State -eq 0) {
                try {
                    $resp = Read-PkiOcspResponse -Bytes $h.Bytes -SerialHex $o.Cert.SerialNumber
                    if ($resp.ResponseStatus -ne 0) { $row.state = 50; $row.error = $script:PkiOcspStatusText[[int]$resp.ResponseStatus]; if (-not $row.error) { $row.error = 'ответчик отказал' }; $row.error += ' (responseStatus {0} {1})' -f $resp.ResponseStatus, @{ 1 = 'malformedRequest'; 2 = 'internalError'; 3 = 'tryLater'; 5 = 'sigRequired'; 6 = 'unauthorized' }[[int]$resp.ResponseStatus] }
                    elseif ($null -eq $resp.CertStatus) { $row.state = 51; $row.error = 'в ответе нет статуса запрошенного сертификата' }
                    else { $cert.status = @{ good = 0; revoked = 1; unknown = 2 }[$resp.CertStatus] }
                } catch { $row.state = 40; $row.error = 'ответ не является ответом OCSP' }
            }
            # The address state is the best outcome of its requests in this pass.
            $row = Set-PkiPartialAddress (Set-PkiRowDiagnostic $row) $h.Dead
            if (-not $responders.Contains($o.Url) -or $responders[$o.Url].state -ge 10) { $responders[$o.Url] = $row }
        }
        foreach ($row in $responders.Values) { [void]$r.ocsp.Add($row) }
        foreach ($url in $opt.TspUrls) {
            if (Test-PkiPassExpired) { [void]$r.tsp.Add((New-PkiUncheckedRow tsp $url)); continue }
            [void]$r.tsp.Add((Test-PkiTspService -Url $url))
        }
    }

    if ($null -ne $cache) {
        foreach ($k in @($cache.crl_issuers.Keys)) { if ($opt.CrlUrls -notcontains $k) { $cache.crl_issuers.Remove($k) } }
        foreach ($url in $opt.CrlUrls) {
            if (-not $cache.crl_issuers.ContainsKey($url)) { continue }
            $learned = $cache.crl_issuers[$url]
            if ($learned.aki -and -not $d.Cas.Contains($learned.aki)) {
                $d.Cas[$learned.aki] = @{ Ca = (Get-PkiCommonName $learned.issuer); Aki = $learned.aki; Issuer = $learned.issuer; Source = 'EXPLICIT'; CdpUrls = New-Object Collections.ArrayList }
                [void]$d.Cas[$learned.aki].CdpUrls.Add($url)
            }
        }
        Save-PkiCache $CacheDir $cache
    }
    if ($opt.Local -and $d.Cas.Count -gt 0) {
        try {
            $crls = @(Read-PkiLocalCrls -StoreHandle $LocalStoreHandle)
            foreach ($row in (Get-PkiLocalCheck -Cas $d.Cas -Crls $crls -NetworkRows $r.crl -Now $now)) { [void]$r.local.Add($row) }
        } catch {
            $r.sources_complete = 0
            [void]$r.sources.Add([ordered]@{ name = 'store:CA crls'; state = 1; certs = 0; reason = 'SOURCE_NOT_VISIBLE'; action = 'CHECK_ACCESS' })
            $r.incomplete++
        }
    }

    # Objects of the signature infrastructure found on this host. Zero with a complete pass means the host has
    # no certificates and no declared addresses: nothing about signing is checked, and silence must not read as health.
    $r.objects = $d.Crl.Count + $d.Aia.Count + @($d.Ocsp | ForEach-Object { $_.Url } | Select-Object -Unique).Count + $r.local.Count
    if (-not $opt.Applicable) { $r.diagnostic = Format-PkiDiagnostic $script:PkiReasonText.MONITORING_NOT_APPLICABLE 'DETACH_TEMPLATE' }
    elseif ($r.objects -eq 0 -and $r.sources_complete -eq 1 -and $r.incomplete -eq 0) { $r.diagnostic = Format-PkiDiagnostic $script:PkiReasonText.NO_SIGNING_OBJECTS 'CHECK_APPLICABILITY' }
    foreach ($list in $r.crl, $r.aia, $r.ocsp, $r.tsp) { if (@($list | Where-Object { $_.state -eq 90 }).Count) { $r.deadline = 1 } }
    $granted = @($r.tsp | Where-Object { $_.state -in 0, 2 -and $_.Contains('skew_s') })
    if ($granted.Count) { $r.clock_skew_s = @($granted | Sort-Object { [Math]::Abs($_.skew_s) })[0].skew_s }
    if ($IncludeSubjects) {
        # One row per certificate; the source map already prefers the container over a store copy of it.
        $r.subjects = New-Object Collections.ArrayList
        $listed = @{}
        foreach ($c in $subjects) {
            if ($listed.ContainsKey($c.Thumbprint)) { continue }
            $listed[$c.Thumbprint] = $true
            [void]$r.subjects.Add([ordered]@{ thumbprint = $c.Thumbprint; id = (Get-PkiCertId $c); subject = $c.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false); issuer = $c.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $true)
                not_after = $c.NotAfter; source = $certificateSources[$c.Thumbprint]; in_store = $storeKey.ContainsKey($c.Thumbprint)
                has_private_key = [bool]$storeKey[$c.Thumbprint]; cert = $c })
        }
    }
    $r.ms = [int]$script:PkiPass.ElapsedMilliseconds
    if ($r.incomplete -gt 0 -and [string]::IsNullOrEmpty($r.diagnostic)) {
        $sourceIssue = @($r.sources | Where-Object { $_.reason -and $_.reason -ne 'VALID' })[0]
        if ($null -ne $sourceIssue) { $r.diagnostic = Format-PkiDiagnostic ('{0} (источник {1})' -f $script:PkiReasonText[[string]$sourceIssue.reason], $sourceIssue.name) $sourceIssue.action }
        else { $r.diagnostic = Format-PkiDiagnostic $script:PkiReasonText.UNKNOWN 'CHECK_SOURCE' }
    }
    elseif ([string]::IsNullOrEmpty($r.diagnostic)) {
        $issue = @($r.local | Where-Object { $_.reason -ne 'VALID' })[0]
        if ($null -eq $issue) {
            $rows = @($r.crl + $r.aia + $r.ocsp + $r.tsp | Where-Object { $_.reason -notin @('VALID', $null) })
            # A failure first: a node answering through another address needs nothing from this host.
            $failures = @($rows | Where-Object { (Get-PkiStateLabel $_.state) -eq 'FAIL' })
            $issue = @($failures + $rows)[0]
        }
        # The first failing object, named: the row diagnostic alone does not say which address or CA it is about.
        if ($null -ne $issue) { $r.diagnostic = Format-PkiDiagnostic ('{0} — {1}' -f $(if ($issue.Contains('url')) { $issue.url } else { $issue.ca }), $issue.diagnostic) '' }
    }
    $r
}

# ---------------------------------------------------------------- output

# Output contract, shared with the template: row fields by list (skew_s and key_days of tsp are optional)
# and the value maps. Template.Tests.ps1 checks the template against these tables.
$script:PkiContract = [ordered]@{
    result = @('v', 'ver', 'ms', 'deadline', 'error', 'incomplete', 'sources_complete', 'objects', 'ca_certs', 'diagnostic', 'sources', 'crl', 'aia', 'ocsp', 'certs', 'local', 'tsp', 'clock_skew_s')
    sources = @('name', 'state', 'certs', 'reason', 'action')
    crl = @('url', 'ca', 'state', 'http', 'ms', 'hours_left', 'error', 'reason', 'action', 'diagnostic', 'coverage_managed')
    aia = @('url', 'ca', 'state', 'http', 'ms', 'error', 'reason', 'action', 'diagnostic')
    ocsp = @('url', 'state', 'http', 'ms', 'error', 'reason', 'action', 'diagnostic')
    certs = @('id', 'ca', 'not_after', 'ocsp', 'status', 'source')
    local = @('ca', 'aki', 'state', 'hours_left', 'pct_left', 'source', 'crl_count', 'reason', 'action', 'network_reason', 'endpoint', 'diagnostic')
    tsp = @('url', 'state', 'http', 'ms', 'skew_s', 'key_days', 'error', 'reason', 'action', 'diagnostic')
}
$script:PkiStateNames = [ordered]@{
    '0' = 'OK'; '1' = 'CONTENT_UNCHECKED'; '2' = 'PARTIAL_ADDRESS'; '10' = 'DNS_FAIL'; '20' = 'TIMEOUT'; '22' = 'REFUSED'; '23' = 'FIREWALL_DENIED'; '24' = 'NETWORK_FAIL'
    '30' = 'HTTP_BAD'; '40' = 'BAD_FORMAT'; '41' = 'SIZE_MISMATCH'; '42' = 'ISSUER_MISMATCH'; '43' = 'KEY_MISMATCH'; '44' = 'LIST_EXPIRED'
    '50' = 'SERVICE_REFUSED'; '51' = 'ECHO_MISMATCH'; '52' = 'SERVICE_FAILURE'; '90' = 'NOT_CHECKED'
}
$script:PkiCertStatusNames = [ordered]@{ '-1' = 'NOT_CHECKED'; '0' = 'GOOD'; '1' = 'REVOKED'; '2' = 'UNKNOWN' }
$script:PkiLocalStateNames = [ordered]@{ '0' = 'VALID'; '1' = 'MISSING'; '2' = 'EXPIRED' }
$script:PkiMaxOutput = 55000
$script:PkiFallbackJson = '{"v":1,"ver":"1.7.0","ms":-1,"deadline":0,"error":"JSON serialization failed","incomplete":0}'

# One line of ASCII JSON: non-ASCII as \uXXXX so the console code page cannot corrupt it. Diagnostics are
# degraded before the 60 000-character server safety limit so state, reason and action survive truncation.
function ConvertTo-PkiAsciiJson {
    param($Value)
    $json = ConvertTo-Json -InputObject $Value -Depth 6 -Compress
    [regex]::Replace($json, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
}

function Get-PkiDiagnosticLength {
    param($Result)
    $n = if ($Result.Contains('diagnostic')) { ([string]$Result.diagnostic).Length } else { 0 }
    foreach ($list in 'sources', 'crl', 'aia', 'ocsp', 'tsp', 'local', 'certs') {
        foreach ($row in @($Result[$list])) {
            if ($null -eq $row) { continue }
            foreach ($field in 'reason', 'action', 'source', 'network_reason', 'endpoint', 'error', 'diagnostic') {
                if ($row.Contains($field)) { $n += ([string]$row[$field]).Length }
            }
        }
    }
    $n
}

function ConvertTo-PkiOutput {
    param($Result)
    foreach ($k in @($Result.Keys)) {
        if ($Result[$k] -is [Collections.ArrayList]) { continue }
        if ($Result[$k] -is [Collections.IList]) { $Result[$k] = [object[]]@($Result[$k]) }
    }
    $json = ConvertTo-PkiAsciiJson $Result
    if ($json.Length -gt 55000 -or (Get-PkiDiagnosticLength $Result) -gt 16384) {
        foreach ($list in 'crl', 'aia', 'ocsp', 'tsp', 'local', 'certs', 'sources') {
            foreach ($row in @($Result[$list])) {
                if ($row.Contains('endpoint')) { $row.endpoint = '' }
                if ($row.Contains('error')) { $row.error = '' }
                # Cyrillic costs six characters in ASCII JSON: the start of the sentence says what happened.
                if ($row.Contains('diagnostic') -and ([string]$row.diagnostic).Length -gt 60) { $row.diagnostic = ([string]$row.diagnostic).Substring(0, 59) + [char]0x2026 }
            }
        }
        $diagnostic = if ($Result.Contains('diagnostic')) { [string]$Result['diagnostic'] } else { '' }
        $Result['diagnostic'] = Format-PkiDiagnostic ($diagnostic.Substring(0, [Math]::Min(200, $diagnostic.Length)) + ' [вывод сокращён]') ''
        $json = ConvertTo-PkiAsciiJson $Result
    }
    if ($json.Length -gt 55000 -or (Get-PkiDiagnosticLength $Result) -gt 16384) {
        foreach ($list in 'crl', 'aia', 'ocsp', 'tsp', 'local', 'certs', 'sources') {
            $rows = New-Object Collections.ArrayList
            foreach ($row in @($Result[$list])) { [void]$rows.Add($row) }
            $Result[$list] = $rows
        }
        foreach ($list in 'crl', 'aia', 'ocsp', 'tsp', 'local', 'certs', 'sources') {
            while (@($Result[$list]).Count -gt 0 -and ($json.Length -gt 55000 -or (Get-PkiDiagnosticLength $Result) -gt 16384)) {
                $remove = [Math]::Max(1, [Math]::Ceiling($Result[$list].Count / 10))
                for ($i = 0; $i -lt $remove -and $Result[$list].Count -gt 0; $i++) { [void]$Result[$list].RemoveAt($Result[$list].Count - 1) }
                $json = ConvertTo-PkiAsciiJson $Result
            }
        }
    }
    if ($json.Length -gt $script:PkiMaxOutput) {
        $e = New-PkiErrorResult ("output too large after diagnostic truncation: $($json.Length) characters") $Result['ms']
        $e.incomplete = $Result['incomplete']
        $e.diagnostic = Format-PkiDiagnostic 'вывод сборщика не уложился в предел Zabbix' 'CHECK_OUTPUT_BUDGET'
        $json = ConvertTo-PkiAsciiJson $e
    }
    $json
}

# ---------------------------------------------------------------- Manual diagnostics
# Run by hand: no arguments, or switches. agent2 passes 7 positional arguments (6 when the last macro is empty) whose
# first is 0 or 1, so the Zabbix path below stays untouched. The manual pass also covers the running user: the user's
# store and CryptoPro containers, and a CryptoAPI chain check as that user (trusted root, CRL revocation, user's proxy).

# Template macro defaults, pinned to the template by tests/Template.Tests.ps1.
$script:PkiManualDefaults = @{
    Network = '1'; Local = '1'; Stores = 'My'; Containers = '1'; CrlUrls = ''
    TspUrls = 'http://tsp2012.taxcom.ru/tsp/tsp.srf,http://pki.skbkontur.ru/tsp2012/tsp.srf,http://pki.tax.gov.ru/tsp/tsp.srf'
    ClockMax = 10; TspKeyDays = 30; LocalWarnPct = 50; CertWarnDays = 30
    # Addresses whose problems the template mutes ({$PKI.ALERT:regex:"..."} = 0): known dead addresses of a CA.
    Muted = @('^http://c0000-app005/', '^http://ca.vtb.ru/nuc/ocsp.srf$')
}
# Keys of qualified EDO signatures (GOST R 34.10); tests widen it to the RSA test CA.
$script:PkiSigningKeyOid = '1.2.643.*'
$script:PkiSourceTitles = @{ USER_STORE = 'хранилище пользователя'; STORE = 'хранилище компьютера'; CONTAINER = 'контейнер КриптоПро'; ARGUMENT = 'аргумент'; UNKNOWN = 'неизвестно' }

$script:PkiUsage = @'
EDO PKI Monitor — ручная диагностика подписи для ЭДО на этом компьютере.
  edo-pki.ps1                         сертификаты пользователя и компьютера, контейнеры, CRL, OCSP, штампы, часы
  edo-pki.ps1 -Scope User|Machine|All только пользователь (хранилище и контейнеры), только компьютер или всё
  -Stores My,AddressBook              хранилища компьютера (по умолчанию My)
  -NoContainers                       не читать контейнеры КриптоПро
  -NoLocal                            не проверять списки отзыва, установленные на компьютере
  -Crl http://...,...                 добавить адреса CRL
  -Tsp http://...,...                 свои службы штампов вместо служб по умолчанию
  -Out путь                           сохранить отчёт в путь.txt и путь.json (только локальный путь)
  -Help, -?                           эта справка
Пользователь запускает так: powershell.exe -NoProfile -ExecutionPolicy Bypass -File <путь>\edo-pki.ps1
Код выхода: 0 — FAIL нет, 1 — есть FAIL, ошибка сборщика или проход прерван, 2 — неверные параметры.
'@

# Hand-parsed for the same reason as edo.ps1: a param block would turn the Zabbix call's positional arguments into
# binding errors. Console values arrive as arrays and "-Name:" tokens, -File values as strings.
function ConvertFrom-PkiSwitches {
    param([object[]]$ArgList = @())
    $o = @{ Error = $null; Help = $false; Scope = 'All'; Stores = @($script:PkiManualDefaults.Stores); NoContainers = $false; NoLocal = $false
        Crl = @(); Tsp = @($script:PkiManualDefaults.TspUrls -split ','); Out = '' }
    $names = @('Scope', 'Stores', 'NoContainers', 'NoLocal', 'Crl', 'Tsp', 'Out', 'Help')
    $flags = @('NoContainers', 'NoLocal', 'Help')
    $i = 0
    while ($i -lt $ArgList.Count) {
        $token = "$($ArgList[$i])"; $i++
        if ($token -notmatch '^-([A-Za-z?]+)(:(.*))?\z') { $o.Error = "лишнее значение «$token»"; return $o }
        $name = @($names | Where-Object { $_ -eq $Matches[1] })
        $inline = $Matches[3]
        if ($Matches[1] -eq '?' -or $Matches[1] -eq 'h') { $name = @('Help') }
        if ($name.Count -eq 0) { $o.Error = "неизвестный параметр «$token»"; return $o }
        $name = $name[0]
        if ($flags -contains $name) {
            if ($inline) { $o.Error = "у -$name не бывает значения"; return $o }
            $o[$name] = $true
            continue
        }
        if ($inline) { $value = $inline }
        else {
            if ($i -ge $ArgList.Count -or "$($ArgList[$i])".StartsWith('-')) { $o.Error = "у -$name нет значения"; return $o }
            $value = @($ArgList[$i] | ForEach-Object { "$_" }) -join ','
            $i++
        }
        $list = @($value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        switch ($name) {
            'Scope' {
                $known = @('User', 'Machine', 'All' | Where-Object { $_ -eq $value })
                if ($known.Count -eq 0) { $o.Error = "-Scope: User, Machine или All, а не «$value»"; return $o }
                $o.Scope = $known[0]
            }
            'Stores' {
                foreach ($s in $list) { if ($s -cnotmatch '^[A-Za-z0-9 ]{1,64}\z') { $o.Error = "-Stores: имя хранилища «$s» — только A-Z a-z 0-9 и пробел"; return $o } }
                $o.Stores = $list
            }
            { $_ -eq 'Crl' -or $_ -eq 'Tsp' } {
                foreach ($u in $list) { if (-not (Test-PkiUrl $u)) { $o.Error = "-${name}: «$u» — нужен адрес http:// из A-Z a-z 0-9 . _ / -"; return $o } }
                if ($list.Count -eq 0) { $o.Error = "-$name без адресов"; return $o }
                $o[$name] = $list
            }
            'Out' {
                if ($value -match '^(\\\\|//)') { $o.Error = "-Out: только локальный путь, не «$value»"; return $o }
                $o.Out = $value
            }
            default { $o[$name] = $value }
        }
    }
    $o
}

# Manual mode by switches is for people. Under LocalSystem a first argument starting with "-" can only come from a
# Zabbix macro (the collector's first argument is {$PKI.NETWORK}): it stays a collector call and gets the error JSON.
function Test-PkiManualCall {
    param([object[]]$ArgList, [bool]$IsSystem)
    if ($ArgList.Count -eq 0) { return $true }
    (-not $IsSystem) -and ("$($ArgList[0])" -match '^-[A-Za-z?]')
}

# The more severe of two labels: a check can raise a certificate's label, never lower it.
function Get-PkiWorse {
    param([string]$A, [string]$B)
    if ($A -eq 'FAIL' -or $B -eq 'FAIL') { return 'FAIL' }
    if ($A -eq 'WARN' -or $B -eq 'WARN') { return 'WARN' }
    $A
}

# FAIL, WARN or OK for an address state: 0 OK, 1 (content not checked) and 90 (not checked) WARN, 10..89 FAIL.
function Get-PkiStateLabel {
    param([int]$State)
    if ($State -eq 0) { return 'OK' }
    if ($State -ge 10 -and $State -le 89) { return 'FAIL' }
    'WARN'
}

# The chain as CryptoAPI builds it for the running account, with online revocation: the path signing itself takes
# (trusted root, CRL serials, the user's proxy). The direct probes above cannot see these.
function Get-PkiChainVerdict {
    # -Offline skips revocation: an expired certificate already fails, and a dead CDP would cost the 15 s timeout.
    param($Cert, [bool]$Offline = $false)
    $chain = $null
    try {
        $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = 'Online'
        if ($Offline) { $chain.ChainPolicy.RevocationMode = 'NoCheck' }
        $chain.ChainPolicy.RevocationFlag = 'EntireChain'
        $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(15)
        $built = $chain.Build($Cert)
        $flags = @($chain.ChainStatus | ForEach-Object { "$($_.Status)" } | Select-Object -Unique)
    } catch { return @{ Label = 'WARN'; Text = "цепочка не построена: $(Get-PkiErrorText $_.Exception)"; Flags = '' } }
    finally { if ($null -ne $chain) { $chain.Reset() } }
    $f = $flags -join ','
    if ($flags -contains 'Revoked') { return @{ Label = 'FAIL'; Text = 'CryptoAPI: сертификат в цепочке отозван'; Flags = $f } }
    if ($flags -contains 'NotTimeValid') { return @{ Label = 'FAIL'; Text = 'CryptoAPI: срок действия сертификата в цепочке истёк'; Flags = $f } }
    if ($flags -contains 'UntrustedRoot' -or $flags -contains 'PartialChain') { return @{ Label = 'FAIL'; Text = 'CryptoAPI: цепочка не доверена — корневой сертификат не в доверенных или не найден промежуточный сертификат УЦ (установить сертификаты УЦ)'; Flags = $f } }
    if ($flags -contains 'NotSignatureValid') { return @{ Label = 'FAIL'; Text = 'CryptoAPI: подпись в цепочке не проверяется (для ГОСТ нужен КриптоПро CSP)'; Flags = $f } }
    if ($flags -contains 'RevocationStatusUnknown' -or $flags -contains 'OfflineRevocation') { return @{ Label = 'WARN'; Text = 'CryptoAPI: отзыв не проверен — CRL/OCSP недоступны этому пользователю (сеть, прокси, нет CDP)'; Flags = $f } }
    if ($built -and $flags.Count -eq 0) { return @{ Label = 'OK'; Text = 'CryptoAPI: цепочка доверена, отзыв проверен'; Flags = '' } }
    @{ Label = 'WARN'; Text = "CryptoAPI: $f"; Flags = $f }
}

# Returns the exit code. -Collect and -Sink exist for tests; by hand only -ArgList is passed.
function Invoke-PkiInteractive {
    param(
        [object[]]$ArgList = @(),
        [scriptblock]$Collect = { param($Argv, $UserStores, $CacheDir) Invoke-PkiCollector -Argv $Argv -UserStores $UserStores -IncludeSubjects -CacheDir $CacheDir -PassBudgetMs 300000 },
        [scriptblock]$Sink = { param($text, $color) if ($color) { Write-Host $text -ForegroundColor $color } else { Write-Host $text } },
        [scriptblock]$Chain = { param($Cert, $Offline) Get-PkiChainVerdict $Cert $Offline }
    )
    $report = New-Object Collections.Generic.List[string]
    function Out-Line([string]$Text = '', [string]$Color = '') { $report.Add($Text); & $Sink $Text $Color }
    $colors = [ordered]@{ OK = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; INFO = 'DarkGray' }
    # Every judged row, in order: the summary counts them and names the most important one.
    $rows = New-Object Collections.ArrayList
    function Out-Row([string]$Label, [string]$Text, [string]$Detail = '', [string]$Kind = '') {
        [void]$rows.Add(@{ Label = $Label; Text = $Text; Detail = $Detail; Kind = $Kind })
        Out-Line ('  {0,-4} {1}' -f $Label, $Text) $colors[$Label]
        if ($Detail) { Out-Line "       $Detail" }
    }

    $o = ConvertFrom-PkiSwitches $ArgList
    if ($o.Error) { Out-Line "Ошибка: $($o.Error)" 'Red'; Out-Line $script:PkiUsage; return 2 }
    if ($o.Help) { Out-Line $script:PkiUsage; return 0 }
    $user = $o.Scope -ne 'Machine'
    $machine = $o.Scope -ne 'User'
    $d = $script:PkiManualDefaults
    # Containers follow the running account, so they belong to the user scope; the Zabbix pass sees LocalSystem's.
    $argv = @($d.Network, $(if ($o.NoLocal) { '0' } else { $d.Local }), $(if ($machine) { $o.Stores -join ',' } else { '' }),
        $(if ($user -and -not $o.NoContainers) { $d.Containers } else { '0' }), ((@($d.CrlUrls -split ',' | Where-Object { $_ }) + $o.Crl) -join ','), ($o.Tsp -join ','), '1')
    $userStores = @(); if ($user) { $userStores = @('My') }

    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = 'без прав администратора'
    if ((New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $admin = 'администратор' }
    $sessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $session = "$sessionId"
    if ($sessionId -eq 0) { $session = '0 (служба или удалённый запуск: смарт-карты и прокси пользователя не видны)' }
    Out-Line ('EDO PKI Monitor: диагностика подписи на {0} | {1} ({2}) | сессия {3} | {4:yyyy-MM-dd HH:mm}' -f $env:COMPUTERNAME, $id.Name, $admin, $session, (Get-Date)) 'Cyan'
    $csp = Find-PkiCsptest
    if ($csp -and (Test-Path -LiteralPath $csp)) { Out-Line "КриптоПро CSP: $((Get-Item -LiteralPath $csp).VersionInfo.ProductVersion)" } else { Out-Line 'КриптоПро CSP: не найден — контейнеры не читаются, ГОСТ-цепочки не проверяются' 'Yellow' }
    $scopeText = @{ All = 'пользователь и компьютер'; User = 'только пользователь'; Machine = 'только компьютер' }[$o.Scope]
    Out-Line "Охват: $scopeText. Контейнеры — учётной записи, от которой запущен скрипт (Zabbix видит контейнеры LocalSystem)."

    # The cache under the user's profile, owned by the user: a non-admin cannot create the agent's protected one,
    # and a manual run must not touch it. Containers are always extracted again: the run often follows a reinstall.
    $saved = @{ Sids = $script:PkiCacheSids; Owner = $script:PkiCacheOwner; Age = $script:PkiCacheMaxAgeHours; Discovery = $script:PkiBudget.DiscoveryMs; Csptest = $script:PkiBudget.CsptestMs }
    $script:PkiBudget.DiscoveryMs = 120000
    $script:PkiBudget.CsptestMs = 30000
    $script:PkiCacheOwner = $id.User.Value
    $script:PkiCacheSids = @(@($id.User.Value) + $saved.Sids | Select-Object -Unique)
    $script:PkiCacheMaxAgeHours = 0
    $cacheDir = Join-Path $env:LOCALAPPDATA 'edo-pki-monitor'
    $script:PkiCurrentResult = $null
    $result = $null
    $failure = ''
    $subjectsOut = New-Object Collections.ArrayList
    $verdicts = @{}
    $collected = $false
    try {
        Out-Line 'Проход занимает до нескольких минут: сеть, контейнеры, цепочки...' 'DarkGray'
        $result = & $Collect $argv $userStores $cacheDir
        if ($null -ne $result -and $result.Contains('subjects')) {
            # The CryptoAPI checks belong to the pass: Ctrl+C here still leaves everything above for the report.
            $chainClock = [Diagnostics.Stopwatch]::StartNew()
            foreach ($s in @($result.subjects | Where-Object { $_.cert.PublicKey.Oid.Value -like $script:PkiSigningKeyOid })) {
                if ($chainClock.ElapsedMilliseconds -gt 120000) { break }
                $verdicts[$s.thumbprint] = & $Chain $s.cert ($s.not_after -lt (Get-Date))
            }
        }
        $collected = $true
    } catch {
        # Local reader: the raw message helps more than the sanitized one the Zabbix output needs.
        $failure = $_.Exception.Message
    } finally {
        $script:PkiCacheSids = $saved.Sids; $script:PkiCacheOwner = $saved.Owner; $script:PkiCacheMaxAgeHours = $saved.Age
        $script:PkiBudget.DiscoveryMs = $saved.Discovery; $script:PkiBudget.CsptestMs = $saved.Csptest
        $interrupted = -not $collected
        if ($interrupted) { $result = $script:PkiCurrentResult }
        if ($null -eq $result) { $result = [ordered]@{} }
        $now = Get-Date

        if ($result.Contains('error') -and $result.error) { Out-Line "Ошибка сборщика: $($result.error)" 'Red'; $failure = $result.error }
        if (($result.Contains('incomplete') -and $result.incomplete -gt 0) -or ($result.Contains('deadline') -and $result.deadline -eq 1)) {
            $why = 'часть источников или адресов не проверена'; if ($result.Contains('diagnostic') -and $result.diagnostic) { $why = $result.diagnostic }
            Out-Row 'WARN' 'Проход неполный' $why
        }
        if ($result.Contains('sources') -and @($result.sources).Count) {
            Out-Line
            Out-Line 'Источники сертификатов'
            foreach ($s in $result.sources) {
                $name = [string]$s.name -replace '^user:', ($script:PkiSourceTitles.USER_STORE + ' ') -replace '^store:', ($script:PkiSourceTitles.STORE + ' ') -replace '^containers$', 'контейнеры КриптоПро' -replace '^cache$', 'кэш контейнеров'
                $text = "${name}: сертификатов $($s.certs)"
                if ($s.reason -ne 'VALID') { $text += ' — ' + (Format-PkiDiagnostic ([string]$script:PkiReasonText[[string]$s.reason]) $s.action) }
                Out-Row $(if ($s.state -eq 0) { 'OK' } else { 'WARN' }) $text
            }
        }

        if ($result.Contains('subjects')) {
            Out-Line
            Out-Line 'Сертификаты'
            # Qualified signatures for EDO are GOST keys; RSA/ECC machine certificates (TLS, backup agents) are listed
            # apart and not judged, or every self-signed server certificate would read as a signing failure.
            $gost = @($result.subjects | Where-Object { $_.cert.PublicKey.Oid.Value -like $script:PkiSigningKeyOid })
            $other = @($result.subjects | Where-Object { $_.cert.PublicKey.Oid.Value -notlike $script:PkiSigningKeyOid })
            if ($gost.Count -eq 0) {
                $hint = 'установить сертификат; токен — подключить и пробросить в RDP-сессию'
                if ($sessionId -eq 0) { $hint = 'запустить в сессии пользователя: отсюда его смарт-карты и токены не видны' }
                Out-Row 'WARN' 'Сертификатов ГОСТ для подписи в ЭДО не найдено' "Подписать нечем: $hint." 'cert'
            }
            foreach ($s in $gost) {
                $ocsp = @($result['certs'] | Where-Object { $null -ne $_ -and $_.id -eq $s.id })
                $status = -1; if ($ocsp.Count) { $status = [int]$ocsp[0].status }
                $days = [int][Math]::Floor(($s.not_after - $now).TotalDays)
                $notes = New-Object Collections.ArrayList
                $label = 'OK'
                if ($days -lt 0) { $label = 'FAIL'; [void]$notes.Add('срок действия истёк') }
                elseif ($days -lt $d.CertWarnDays) { $label = 'WARN'; [void]$notes.Add("истекает через $days дн.") }
                if ($status -eq 1) { $label = 'FAIL'; [void]$notes.Add('OCSP: отозван') }
                elseif ($status -eq 2) { $label = Get-PkiWorse $label 'WARN'; [void]$notes.Add('OCSP: статус неизвестен') }
                elseif ($status -eq 0) { [void]$notes.Add('OCSP: действителен') }
                elseif ($ocsp.Count -eq 0) { [void]$notes.Add('OCSP в сертификате нет') }
                $verdict = $verdicts[$s.thumbprint]
                if ($null -eq $verdict) { $verdict = @{ Label = 'WARN'; Text = 'CryptoAPI: цепочка не проверена (проход прерван или не хватило времени)'; Flags = '' } }
                $label = Get-PkiWorse $label $verdict.Label
                [void]$notes.Add($verdict.Text)
                if ($s.in_store -and -not $s.has_private_key) {
                    $label = Get-PkiWorse $label 'WARN'
                    [void]$notes.Add('в хранилище нет связи с закрытым ключом: установить сертификат из контейнера (КриптоПро → «Просмотреть сертификаты в контейнере»)')
                } elseif (-not $s.in_store) { [void]$notes.Add('в личное хранилище не установлен: программы, ищущие сертификат в хранилище, его не увидят') }
                $sourceText = $script:PkiSourceTitles[[string]$s.source]; if (-not $sourceText) { $sourceText = [string]$s.source }
                Out-Row $label ('{0} | УЦ: {1} | до {2:yyyy-MM-dd} | {3} | {4}' -f $s.subject, $s.issuer, $s.not_after, $sourceText, $s.thumbprint.Substring(0, 8)) ($notes -join '; ') 'cert'
                [void]$subjectsOut.Add([ordered]@{ thumbprint = $s.thumbprint; subject = $s.subject; issuer = $s.issuer; not_after = $s.not_after.ToString('o'); days_left = $days
                    source = $s.source; has_private_key = $s.has_private_key; ocsp_status = $status; chain = $verdict.Label; chain_flags = $verdict.Flags; label = $label; notes = @($notes) })
            }
            if ($other.Count) {
                Out-Line ('  прочие сертификаты (не ГОСТ, для ЭДО не используются): ' + (@($other | ForEach-Object { '{0} до {1:yyyy-MM-dd}' -f $_.subject, $_.not_after }) -join '; ')) 'DarkGray'
            }
        }

        foreach ($section in @(@{ Key = 'crl'; Title = 'Списки отзыва (CRL) по сети' }, @{ Key = 'aia'; Title = 'Сертификаты УЦ по AIA' }, @{ Key = 'ocsp'; Title = 'Службы OCSP' }, @{ Key = 'tsp'; Title = 'Службы штампов времени (TSP)' })) {
            if (-not $result.Contains($section.Key) -or @($result[$section.Key]).Count -eq 0) { continue }
            Out-Line
            Out-Line $section.Title
            foreach ($row in $result[$section.Key]) {
                $label = Get-PkiStateLabel $row.state
                $text = "$($row.url)"
                if ($row.Contains('ca') -and $row.ca) { $text += " | УЦ: $($row.ca)" }
                if ($row.ms -ge 0) { $text += " | $($row.ms) мс" }
                if ($section.Key -eq 'crl' -and $row.hours_left -ge 0) { $text += " | действует ещё $([int]$row.hours_left) ч" }
                if ($section.Key -eq 'tsp' -and $null -ne $row['key_days']) {
                    $text += " | ключ службы ещё $($row.key_days) дн."
                    if ($row.key_days -lt $d.TspKeyDays -and $label -eq 'OK') { $label = 'WARN' }
                }
                if ($section.Key -eq 'tsp' -and $null -ne $row['skew_s']) { $text += (' | расхождение часов {0:0.0} с' -f $row.skew_s) }
                $detail = [string]$row.diagnostic
                if ($label -eq 'FAIL' -and @($d.Muted | Where-Object { $row.url -match $_ }).Count) {
                    $label = 'INFO'
                    $detail += ' Тревога по этому адресу отключена в шаблоне ({$PKI.ALERT}=0): известный нерабочий адрес УЦ, на подпись не влияет, если другие адреса УЦ работают.'
                }
                Out-Row $label $text $detail.Trim()
            }
        }

        if ($result.Contains('local') -and @($result.local).Count) {
            Out-Line
            Out-Line 'Списки отзыва, установленные на компьютере (хранилище CA)'
            # Windows does not fill the CA store with EDO lists itself: a missing list matters only where lists are
            # installed by hand (certmgr), so it is a warning; an installed list that went stale is a failure.
            foreach ($row in $result.local) {
                $label = @{ 0 = 'OK'; 1 = 'WARN'; 2 = 'FAIL' }[[int]$row.state]
                if ($row.state -eq 0 -and $row.pct_left -ge 0 -and $row.pct_left -lt $d.LocalWarnPct) { $label = 'WARN' }
                $text = "УЦ: $($row.ca)"
                if ($row.state -eq 0) { $text += (' | действует ещё {0} ч ({1}% периода)' -f [int]$row.hours_left, [int]$row.pct_left) }
                Out-Row $label $text ([string]$row.diagnostic)
                if ($row.state -eq 1) { Out-Line '       Важно, только если на этом компьютере списки отзыва ставят вручную (certmgr -inst -store mCA -crl); иначе CryptoAPI скачивает их сам — см. проверку цепочки выше.' 'DarkGray' }
            }
        }

        if ($result.Contains('clock_skew_s')) {
            Out-Line
            $skew = [double]$result.clock_skew_s
            if ([Math]::Abs($skew) -gt $d.ClockMax) { Out-Row 'FAIL' ("Часы компьютера расходятся со службами штампов на {0:0.0} с (допустимо {1} с): синхронизировать время" -f $skew, $d.ClockMax) }
            else { Out-Row 'OK' ('Часы компьютера: расхождение со службами штампов {0:0.0} с' -f $skew) }
        }

        Out-Line
        if ($interrupted) {
            $why = '.'; if ($failure) { $why = " ошибкой: $failure." }
            Out-Line "Проход прерван$why Выше — только то, что успели проверить." 'Yellow'
        }
        $labels = @($rows | ForEach-Object { $_.Label })
        $counts = @(foreach ($l in @($colors.Keys)) { $n = @($labels | Where-Object { $_ -eq $l }).Count; if ($n) { "$n $l" } })
        $summaryColor = 'Green'
        if ($labels -contains 'FAIL' -or $interrupted) { $summaryColor = 'Red' } elseif ($labels -contains 'WARN') { $summaryColor = 'Yellow' }
        $ms = 0; if ($result.Contains('ms')) { $ms = $result.ms }
        Out-Line ("Итог (проверок: {0}, {1} с): {2}" -f $labels.Count, [int]($ms / 1000), ($counts -join ', ')) $summaryColor
        # The most important row: a failing certificate (signing itself), then any failure, then any warning.
        $main = @($rows | Where-Object { $_.Label -eq 'FAIL' -and $_.Kind -eq 'cert' }) + @($rows | Where-Object { $_.Label -eq 'FAIL' }) + @($rows | Where-Object { $_.Label -eq 'WARN' })
        if ($main.Count) { Out-Line "Главное: $($main[0].Text)" $summaryColor; if ($main[0].Detail) { Out-Line "         $($main[0].Detail)" $summaryColor } }
        elseif (-not $interrupted -and -not $failure) { Out-Line 'Главное: проблем не найдено — сертификаты действительны, цепочки доверены, службы УЦ отвечают.' 'Green' }

        if ($o.Out) {
            # Relative to the PowerShell location; [IO.File] alone would resolve against the process directory.
            $base = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(($o.Out -replace '\.(txt|json)\z', ''))
            try {
                $utf8 = New-Object Text.UTF8Encoding($true)
                Out-Line
                Out-Line "Отчёт: $base.txt, $base.json"
                $json = [ordered]@{}
                foreach ($k in @($result.Keys)) { if ($k -ne 'subjects') { $json[$k] = $result[$k] } }
                $json['subjects'] = @($subjectsOut)
                $json['interrupted'] = $interrupted
                [IO.File]::WriteAllLines("$base.txt", $report.ToArray(), $utf8)
                [IO.File]::WriteAllText("$base.json", (ConvertTo-Json -InputObject $json -Depth 6), $utf8)
            } catch { Out-Line "Не удалось сохранить отчёт: $(Get-PkiErrorText $_.Exception)" 'Red' }
        }
    }
    if ($interrupted -or $failure -or @($rows | Where-Object { $_.Label -eq 'FAIL' }).Count) { return 1 }
    0
}

if ($MyInvocation.InvocationName -ne '.') {
    $ProgressPreference = 'SilentlyContinue'
    $WarningPreference = 'SilentlyContinue'
    if (Test-PkiManualCall $args ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem)) {
        $code = 1
        try { $code = Invoke-PkiInteractive -ArgList $args } finally { [Environment]::Exit($code) }
    }
    $json = $script:PkiFallbackJson
    try {
        $coverage = $args.Count -ge 8 -and $args[7] -ceq 'coverage'
        if ($coverage -and ($args.Count -ne 9 -or $args[8] -cnotmatch '^[01]\z')) { throw 'invalid CRL coverage flag' }
        $budget = if ($coverage) { 570000 } else { $script:PkiBudget.PassMs }
        $result = Invoke-PkiCollector -Argv ([string[]]@($args)) -Coverage:$coverage -PassBudgetMs $budget
        if ($coverage -and $result.Contains('diagnostic') -and $result.diagnostic.Length -gt 2000) { $result.diagnostic = $result.diagnostic.Substring(0, 1999) + [char]0x2026 }
        $json = ConvertTo-PkiOutput $result
    } catch {
        try { $json = ConvertTo-PkiOutput (New-PkiErrorResult (Get-PkiErrorText $_.Exception)) } catch { $json = $script:PkiFallbackJson }
    }
    [Console]::Out.Write($json)
    exit 0
}
