<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# RELEASE NOTES:

## Pre-release

* Features
  - Update the NGAP ASN.1 library to 3GPP TS 38.413 v18.11.0 (via oai-cn5g-common-src)
* Fixes
  - Encode the optional IEs of PDU Session Modification Command with their IEI
  - Encode NAS IEs to their declared length (ENCODE_U8/U16/U32 macros)
  - Do not send an N1N2MessageTransfer when the N1 or N2 message cannot be built
  - Keep the DL tunnel when the PDU Session Resource Modify Response carries no DL NG-U UP TNL Information
  - Decode the QoS flow description operation code and the QoS rule precedence/QFI in NAS
  - Leave out the Authorized QoS rules IE of PDU Session Modification Command when there is no rule

## v2.2.1 -- April 2026

* Build and CI fixes for RHEL 9 based environments
  - Switch container registry usage to `registry.redhat.io`
  - Replace RHEL `yq` image pull with direct GitHub download flow
  - Pass the EPEL URL as a parameter in Jenkins RHEL jobs
* Licensing and documentation
  - Re-license the project from OAI Public License v1.1 to CSSL v1.0
  - Re-license documentation under CC-BY-4.0 and orchestration/CI assets under MIT
  - Add `NOTICE`, `LICENSES/`, and related contribution/documentation updates

## v2.2.0 -- December 2025

* Features
  - Ethernet PDU session
  - Support framed routing
  - Support QoS enforcement
  - Support SMF Registration/Deregistration towards UDM
  - SM Policy Association Establishment/Modification/Termination
  - SM Policy Notification
  - SM Context Status Notify
  - Trigger the asociation with the UPFs in the configuration file even NRF discovery option is enabled
  - Support TLS
* Fixes
  - Default QoS info: ARP values
  - Add NF Service List in SMF profile
  - Fix SmfEventExposurePathSubscriptionsSubscriptionId
  - Fix SMF SM context update endpoint
  - Add SubscriptionID for SubscriptionData
  - Fix NRF URI
  - Fix NRF NF Discovery SearchNFInstances URI
  - Fix UDM SDM URI
  - Mime parser with insensitive content-type
  - SD with/without 0x prefix
  - Add fix for QoSFlowDescriptons and QoSFlows IE length
  - Fix GTP TEID IE
* Tech Debt
  - Add support for Ubuntu 24.04
  - Add support for RHEL 10, update container images to UBI 10
  - Fix build issue in non-containerized environment
* Miscellaneous
  - Code refactoring: NAS SM IEs, NGAP IEs

## v2.1.0 -- August 2024

* Features
  - Use HTTP Request Timeout parameter from Conf file
  - Support advanced `UpfInfo` from config file, allows to configure different UPF flavors without NRF
  - Resolve UPF from config file 10 times every 2 seconds, allowing flexibility in start order
* Fixes
  - Fix multiple PDU session SEID handling
  - Fix issue for PDU session establishment
  - Fix: properly ending any thread and not generating seg fault when stopping smf process
  - Fix N1/N2 handling between AMF and SMF when gNB exits
  - Fix(handover): Check if N2 SM Info is set in HO Complete
  - Fix: smf expecting CreatedPDR in n4_session_establishment_response when UPF that does not support TEID Creation
  - Fix: NGAP S-AMBR encoding from bitrate string
  - Fix: Allow lower-case SD values and also allow 0xSD values in config
  - Fix HTTP/2 server shutdown
  - Fix error message upon PFCP session establishment request
  - Fix SMF crash on startup when peer UPF is not reachable
* Tech Debt
  - Stopping support for RHEL8/Rocky8 in favor of RHEL9/Rocky9
  - Graph refactor, preparation for QoS handling
  - Resynch SMF with common source git-submodule and use utils from there
  - Move SMF SBI models to common src git submodule
  - HTTP client cpr library refactoring effort

## v2.0.1 -- January 2024

* Features
  - Add N1/N2 info in the message response to AMF if available
* Fixes
  - Remove NRF dependency from SMF
* Tech debt
  - Refactor SMF PFCP associations to always use UPF info

## v2.0.0 -- December 2023

* Features
  - Support YAML configuration file
    * Yaml validation default value
    * Make DNS configurable per DNN
    * Add CIDR DNN configuration
    * implement UpfInfo parsing for YAML config
  - Support getting SMF configuration with the new SMF configuration API
  - Handled traffic redirection PCF policy
  - Giving users possibility to configure SMF info themselves
  - Removed SBI DNS lookup upon start of SMF
  - De-register to NRF on exit
  - Enabled event exposure in HTTP/2 API server
* Fixes
  - Fixed ULCL support in SM context update procedure
  - Fixed SEID assignment in N4 session establishment request
  - Fixed Service Request handling
  - Fixed YAML config issues
  - Fixed Handle IE Usage Report in session deletion response
  - Fixed SMF selection (NRF registration) when local subscription info is not used
* Tech debt
  - Updated common models to 3GPP TS 29.571 Release 16.13.0 and moved them to the shared common submodule
  - Updated SMF-specific NRF models to Release 16.15.0 and moved them to the shared common submodule
  - Updated PCF models to Release 16.17.0 and moved them to the shared common submodule
  - Switching to clang-format-12
  - Published image on Docker-Hub is using now Ubuntu-22 as base image
    * Ubuntu-18 is no longer supported

## v1.5.1 -- May 2023

* Fix N1N2 Content message
* Remove ranInfo field in n2infocontainer
* Fix encoding NAS header
* Resolved QoS Flow info missing in N2 Handover Preparation
* Fix SUPI format: Use IMSI as SUPI
* Fix: Send PDU Session Reject when PDU session fails before SMF procedure is started
* Fix HTTP header
* Fixing config parameter read
* Fix for IE Redirect Information
* Fix: Associate node id based on node id type
* Use N3 ip address from NF profile if provided
* Fix: UL TEID for multiple created PDR
* Fix for encode/decode of create QER IE
* Support for DL PDR in session establishment
* Use NWI from config file when no UPF profile is associated
* Fix HTTP/2 issue with PCF
* Code Refactoring for:
  * Logging mechanism (runtime log level selection)
  * Installation / build scripts
  * Continuous Integration scripts
* Published image on Docker-Hub is using now Ubuntu-20 as base image
  * We will soon obsolete the build system for Ubuntu18.04

## v1.5.0 -- January 2023

* Feature improvements:
  * PDU SESS EST + Qos Monitoring events exposure
  * Giving some time for FQDN resolution
  * PFCP: removing dependency to folly
  * Add IEs to support UE Rel 16
  * Added and integrated UPF graph instead of PFCP associations list
    * Supported scenarios:
      - I-UPF / A-UPF N9
      - UL CL
  * Implement Npcf_SMPolicyControl API client
  * Changing the configuration file to jinja2-based approach
    * At least one slice (slice #0) shall be completely defined
  * Ubuntu22 and cgroup2 support
* Fixes:
  * Fix openapi cause
  * Fix small issue for Mime parser for normal message
  * Fix Volume Threshold IE to PFCP Create URR IE
  * Fix mcc mnc 00 udr
  * Fix issues to work with Release-16 COTS UE
  * Fix issue when there's no valid reply from UPF for PDU session release
  * Fix Protocol identifier Selected Bearer Control Mode
  * Fix issue for Static UE IP Addr
  * Fix URR ID in IE Create URR (post UPF graph implementation)
  * Fix issue for Full DNN (APN Operator Identifier)
* Docker image improvements
  * Fixed docker exit by catching SIGTERM
  * release mode does not use libasan anymore --> allocation of 20T virtual memory is no longer done

## v1.4.0 -- July 2022

* Fix for handling S-NSSAI
* Add support for IMS
* HTTP/2 support for SBI interface
* Add usage reporting feature
* Flexible MTU
* Support for Ubuntu 20.04 bare-metal installation
* Official images produced by CI are pushed to `oaisoftwarealliance` Docker-Hub Team account
* Reduce image size


## v1.3.0 -- January 2022

* Update NWI from NF profile
* Update SMF profile
* Added retry for PFCP association request
* More flexible DNN/IP ranges when deploying container
* Fix retrieving the list of NWI
* Fix entreprise IE decoding
* Fix issue for UPF selection
* Fix for IE Measurement Period
* Docker optimization

## v1.2.1 -- October 2021

* Fix build issue
* Fix UPF selection
* Timers handling: T3591/T3952

## v1.2.0 -- September 2021

* Event Exposure implemented
* UPF profile update
* Support for URR query
* Bug fixes

## v1.1.0 -- July 2021

* PFCP Release 16 support
* NRF registration
  - with FQDN DNS resolution
* support for multiple UPF instances
* Dotted DNN support
* use (SST, SD) to get the subscription information
* Bug fixes
* Full support for Ubuntu18 and RHEL8

## v1.0.0 -- September 2020

* Initial release, SMF can handle basic PDU session-related procedures e.g., session establishment request, session modification and session release.

