# Included data

Snapshots were retrieved on 13 December 2026 UTC. These inputs are static. There are no automatic feed requests.

* The [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) is bundled unmodified in app/src/main/assets/suffix.dat, including its source notice. Its header identifies revision 79cdcf4501bbcdc632b0d563041d6a1612edfd06. See [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/).
* [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) supplied phishing-domains-ACTIVE.txt. SHA-256 of the raw input was 3e9ed4421128e8e39a69e809ac48e3bbf6451b0b908c22248ff8b1f7cb7bfc25. The MIT copyright and license are in app/src/main/assets/PHISHING-LICENSE.txt. The app stores 393,234 sorted unique 16-byte SHA-256 prefixes of stripped, lowercase lines containing a dot. This exact-host signal raises risk and does not confer the Known Threat label. Hostnames are never visited.
* ESET Research's [GravityRAT](https://github.com/eset/malware-ioc/tree/master/gravityrat) and [VajraSpy](https://github.com/eset/malware-ioc/tree/master/vajraspy) supplied 16 distinct SHA-256 indicators from their samples.sha256 files. Only published digest values are included. No samples were retrieved. This tiny set provides extremely limited coverage.
* See [MODEL.md](MODEL.md) for the public SMS corpus, license, added data and evaluation. The trained asset and all parity examples are in this source distribution.

Refresh indicators only after verifying provenance, dates, license, false-positive handling and redistribution terms. Rebuild the APK and rerun the checks after replacing an input. Do not treat the static list as a current reputation service.
