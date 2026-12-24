// SPDX-License-Identifier: MPL-2.0
/*
 * WCOS security-suite prototype rules (M0).
 * Written for this project. No third-party or vendor rules are included.
 *
 * The EICAR pattern is written as a hex string so this file does not contain the
 * literal EICAR test string (which would trip other scanners that inspect the repo).
 * EICAR is the industry-standard *harmless* anti-malware test file.
 */

rule WCOS_EICAR_Test_File
{
    meta:
        description = "EICAR standard anti-malware test file (harmless)"
        severity = "test"
        author = "WCOS security suite prototype"
    strings:
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar
}

rule WCOS_Synthetic_Test_Marker
{
    meta:
        description = "Harmless marker used by the prototype's own tests"
        severity = "test"
        author = "WCOS security suite prototype"
    strings:
        $m = { 57 43 4F 53 2D 53 59 4E 54 48 45 54 49 43 2D 4D 41 4C 57 41 52 45 2D 4D 41 52 4B 45 52 2D }  /* hex of the harmless marker, so this file does not match itself */
    condition:
        $m
}
