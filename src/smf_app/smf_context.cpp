/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "smf_context.hpp"

#include <algorithm>
#include <boost/algorithm/string.hpp>
#include <memory>

#include "3gpp_24.501.hpp"
#include "3gpp_29.500.h"
#include "3gpp_29.502.h"
#include "3gpp_29.512.h"
#include "3gpp_commons.h"
#include "Cause.hpp"
#include "SmfEventNotification.h"
#include "UsageReport.h"
#include "PduSessionModificationCommandReject.hpp"
#include "PduSessionModificationRequest.hpp"
#include "PduSessionResourceSetupResponseTransfer.hpp"
#include "PduSessionType.h"
#include "FailureCode.h"
#include "FailureCode_anyOf.h"
#include "PartialSuccessReport.h"
#include "PlmnId.h"
#include "RuleReport.h"
#include "RuleStatus.h"
#include "RuleStatus_anyOf.h"
#include "QosFlowPerTnlInformation.hpp"
#include "RefToBinaryData.h"
#include "SmContextCreatedData.h"
#include "SmContextUpdateError.h"
#include "SmPolicyContextData.h"
#include "SmPolicyDecision.h"
#include "SmPolicyDeleteData.h"
#include "SmPolicyUpdateContextData.h"
#include "Snssai.h"
#include "_5gsmCause.hpp"
#include "common_defs.hpp"
#include "conversions.h"
#include "http_client.hpp"
#include "itti.hpp"
#include "logger.hpp"
#include "smf_sbi_helper.hpp"
#include "smf_3gpp_conversions.hpp"
#include "smf_app.hpp"
#include "smf_config.hpp"
#include "smf_event.hpp"
#include "smf_n1.hpp"
#include "smf_n2.hpp"
#include "smf_n7.hpp"
#include "smf_paa_dynamic.hpp"
#include "smf_pfcp_association.hpp"
#include "smf_procedure.hpp"
#include "smf_policy_manager.hpp"
#include "smf_sbi.hpp"
#include "string.hpp"
#include "utils.hpp"
#include "mime_parser.hpp"
#include "http_definitions.hpp"
#include "fqdn.hpp"

using namespace oai::app::smf;
using namespace oai::utils;
using namespace oai::utils::sdf_conversions;
using namespace oai::common::sbi;
using namespace oai::ngap;

extern itti_mw* itti_inst;
extern smf_sbi* smf_sbi_inst;
extern oai::app::smf::smf_app* smf_app_inst;
extern std::unique_ptr<oai::config::smf::smf_config> smf_cfg;

//------------------------------------------------------------------------------
void smf_pdu_session::get_pdu_session_id(uint32_t& psi) const {
  psi = pdu_session_id;
}

//------------------------------------------------------------------------------
uint32_t smf_pdu_session::get_pdu_session_id() const {
  return pdu_session_id;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set(const paa_t& paa) {
  switch (paa.pdu_session_type.pdu_session_type) {
    case PDU_SESSION_TYPE_E_IPV4:
      ipv4                              = true;
      ipv6                              = false;
      ipv4_address                      = paa.ipv4_address;
      pdu_session_type.pdu_session_type = paa.pdu_session_type.pdu_session_type;
      break;
    case PDU_SESSION_TYPE_E_IPV6:
      ipv4                              = false;
      ipv6                              = true;
      ipv6_address                      = paa.ipv6_address;
      pdu_session_type.pdu_session_type = paa.pdu_session_type.pdu_session_type;
      break;
    case PDU_SESSION_TYPE_E_IPV4V6:
      ipv4                              = true;
      ipv6                              = true;
      ipv4_address                      = paa.ipv4_address;
      ipv6_address                      = paa.ipv6_address;
      pdu_session_type.pdu_session_type = paa.pdu_session_type.pdu_session_type;
      break;
    case PDU_SESSION_TYPE_E_UNSTRUCTURED:
    case PDU_SESSION_TYPE_E_ETHERNET:
    case PDU_SESSION_TYPE_E_RESERVED:
      ipv4                              = false;
      ipv6                              = false;
      pdu_session_type.pdu_session_type = paa.pdu_session_type.pdu_session_type;
      break;
    default:
      Logger::smf_app().error(
          "smf_pdu_session::set(paa_t) Unknown PDN type %d",
          paa.pdu_session_type.pdu_session_type);
  }
}

//------------------------------------------------------------------------------
void smf_pdu_session::get_paa(paa_t& paa) {
  switch (pdu_session_type.pdu_session_type) {
    case PDU_SESSION_TYPE_E_IPV4:
      ipv4             = true;
      ipv6             = false;
      paa.ipv4_address = ipv4_address;
      break;
    case PDU_SESSION_TYPE_E_IPV6:
      ipv4             = false;
      ipv6             = true;
      paa.ipv6_address = ipv6_address;
      break;
    case PDU_SESSION_TYPE_E_IPV4V6:
      ipv4             = true;
      ipv6             = true;
      paa.ipv4_address = ipv4_address;
      paa.ipv6_address = ipv6_address;
      break;
    case PDU_SESSION_TYPE_E_UNSTRUCTURED:
    case PDU_SESSION_TYPE_E_ETHERNET:
    case PDU_SESSION_TYPE_E_RESERVED:
      ipv4 = false;
      ipv6 = false;
      break;
    default:
      Logger::smf_app().error(
          "smf_pdu_session::get_paa (paa_t) Unknown PDN type %d",
          pdu_session_type.pdu_session_type);
  }
  paa.pdu_session_type.pdu_session_type = pdu_session_type.pdu_session_type;
}

//------------------------------------------------------------------------------
void smf_pdu_session::deallocate_ressources(const std::string& dnn) {
  // Releasing twice is not harmless: deallocate_resources() hands the PDR, QER,
  // FAR, URR and QoS rule ids back to their generators and clear_session() then
  // zeroes them, so a second call frees id 0 into each generator and those ids
  // can come back out for another session. The release_paa() call below is
  // already protected by ipv4, which clear() resets, but that guard covers the
  // address only. A UE that answers the Release Command with a Release Complete
  // reaches this function from both the release procedure and
  // handle_pdu_session_update_sm_context_request, so the second call is a
  // normal occurrence rather than an edge case.
  if (resources_deallocated) {
    Logger::smf_app().debug(
        "Resources associated with this PDU Session were already released");
    return;
  }

  // The SM Policy Association at the PCF is one of the resources this session
  // holds. Release it here rather than at each caller, so that every path that
  // ends a session frees it: the Release SM Context Request from the AMF, the
  // network-requested release, and the last expiry of T3592. Only the
  // UE-initiated path used to do this, and the association survived at the PCF
  // for the PCF's lifetime on all the others.
  terminate_policy_association();

  m_session_handler->deallocate_resources();

  if (ipv4 && !dnn.empty()) {
    paa_dynamic::get_instance().release_paa(dnn, ipv4_address);
  }
  clear();
  // Set after clear(), not before: clear() resets this flag along with the rest
  // of the session state, so setting it earlier would undo the guard.
  resources_deallocated = true;
  Logger::smf_app().info(
      "Resources associated with this PDU Session have been released");
}

void smf_pdu_session::set_seid(const uint64_t& s) {
  seid = s;
}

//------------------------------------------------------------------------------
std::string smf_pdu_session::toString() const {
  std::string s = {};

  bool is_released = false;
  if (pdu_session_status == pdu_session_status_t::Inactive) is_released = true;
  if (!is_released) {
    s.append("\tPDU Session ID:\t\t\t")
        .append(std::to_string((uint8_t) pdu_session_id))
        .append("\n");
    s.append("\tDNN:\t\t\t").append(dnn).append("\n");
    s.append("\tS-NSSAI:\t\t\t").append(snssai.toString()).append("\n");
    s.append("\tPDN type:\t\t")
        .append(pdu_session_type.to_string())
        .append("\n");
  }
  if (ipv4)
    s.append("\tPAA IPv4:\t\t")
        .append(conv::toString(ipv4_address))
        .append("\n");
  if (ipv6)
    s.append("\tPAA IPv6:\t\t")
        .append(conv::toString(ipv6_address))
        .append("\n");
  if (default_qfi.qfi) {
    s.append("\tDefault QFI:\t\t")
        .append(std::to_string(default_qfi.qfi))
        .append("\n");
  } else {
    s.append("\tDefault QFI:\t\t").append("No QFI available").append("\n");
  }
  if (!is_released) {
    s.append("\tSEID:\t\t\t").append(std::to_string(seid)).append("\n");
  }

  if (m_session_handler->has_session_graph()) {
    s.append(m_session_handler->get_session_graph()->to_string("\t"));
  }

  if (policy_ptr) {
    s.append("\t Policy Decision:").append("\n");
    s.append(policy_ptr->toString());
  }

  return s;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_pdu_session_status(const uint8_t& status) {
  // TODO: Should consider congestion handling
  Logger::smf_app().info(
      "Set PDU Session Status to %s", get_pdu_session_status_str(status));
  std::unique_lock lock(m_pdu_session_mutex);
  pdu_session_status = status;
}

//------------------------------------------------------------------------------
uint8_t smf_pdu_session::get_pdu_session_status() const {
  std::shared_lock lock(m_pdu_session_mutex);
  return pdu_session_status;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_upCnx_state(const upCnx_state_e& state) {
  Logger::smf_app().info(
      "Set upCnxState to %s",
      upCnx_state_e2str.at(static_cast<int>(state)).c_str());
  std::unique_lock lock(m_pdu_session_mutex);
  upCnx_state = state;
}

//------------------------------------------------------------------------------
upCnx_state_e smf_pdu_session::get_upCnx_state() const {
  std::shared_lock lock(m_pdu_session_mutex);
  return upCnx_state;
}

//------------------------------------------------------------------------------
namespace {
void log_paging_decision(
    const uint64_t& seid, const char* method, bool accepted,
    const paging_stage_e& stage_before, const paging_stage_e& stage_after,
    const upCnx_state_e& up_state, bool armed, bool n4_busy,
    uint16_t n4_in_flight) {
  Logger::smf_app().debug(
      "[SEID 0x%llx] %s -> %s (stage %d -> %d) [%s -> %s], upCnxState %s, "
      "armed %d, n4_busy %d, n4_in_flight %u",
      (unsigned long long) seid, method, accepted ? "ACCEPT" : "REJECT",
      static_cast<int>(stage_before), static_cast<int>(stage_after),
      paging_stage_e2str.at(static_cast<int>(stage_before)).c_str(),
      paging_stage_e2str.at(static_cast<int>(stage_after)).c_str(),
      upCnx_state_e2str.at(static_cast<int>(up_state)).c_str(), armed, n4_busy,
      n4_in_flight);
}

//------------------------------------------------------------------------------
// Called without m_pdu_session_mutex held: the ITTI timer list has its own
// lock
void remove_paging_n2_wait_timer(timer_id_t timer_id) {
  if (timer_id != ITTI_INVALID_TIMER_ID) itti_inst->timer_remove(timer_id);
}
}  // namespace

//------------------------------------------------------------------------------
void smf_pdu_session::n4_in_flight_inc() {
  std::unique_lock lock(m_pdu_session_mutex);
  if (n4_procedures_in_flight == UINT16_MAX) {
    Logger::smf_app().error(
        "[SEID 0x%llx] N4 procedures in flight saturated at %u, not increasing",
        (unsigned long long) seid, n4_procedures_in_flight);
  } else {
    n4_procedures_in_flight++;
  }
  // Refreshed on every increment, not only on the 0 -> 1 edge: a timestamp
  // pinned at the moment of a lost response would make later N4 work read as
  // stale and let graph walks overlap forever.
  n4_in_flight_since = std::chrono::steady_clock::now();
  Logger::smf_app().debug(
      "[SEID 0x%llx] N4 procedures in flight: %u", (unsigned long long) seid,
      n4_procedures_in_flight);
}

//------------------------------------------------------------------------------
void smf_pdu_session::n4_in_flight_dec() {
  std::unique_lock lock(m_pdu_session_mutex);
  if (n4_procedures_in_flight == 0) {
    Logger::smf_app().error(
        "[SEID 0x%llx] N4 procedures in flight already 0, not decreasing",
        (unsigned long long) seid);
    return;
  }
  n4_procedures_in_flight--;
  Logger::smf_app().debug(
      "[SEID 0x%llx] N4 procedures in flight: %u", (unsigned long long) seid,
      n4_procedures_in_flight);
}

//------------------------------------------------------------------------------
uint16_t smf_pdu_session::get_n4_in_flight() const {
  std::shared_lock lock(m_pdu_session_mutex);
  return n4_procedures_in_flight;
}

//------------------------------------------------------------------------------
bool smf_pdu_session::n4_in_flight_is_stale() const {
  std::shared_lock lock(m_pdu_session_mutex);
  // n4_in_flight_since is refreshed on every registration, so this holds
  // only when every registered N4 procedure is stale
  return (n4_procedures_in_flight != 0) &&
         ((std::chrono::steady_clock::now() - n4_in_flight_since) >=
          std::chrono::seconds(PAGING_STALE_SECONDS));
}

//------------------------------------------------------------------------------
bool smf_pdu_session::try_begin_paging() {
  // A single lock, held from the test through the set.
  std::unique_lock lock(m_pdu_session_mutex);
  const paging_stage_e stage_before = paging_stage;

  if (upCnx_state != upCnx_state_e::UPCNX_STATE_DEACTIVATED) {
    log_paging_decision(
        seid, "try_begin_paging", false, stage_before, paging_stage,
        upCnx_state, paging_armed, n4_procedures_in_flight != 0,
        n4_procedures_in_flight);
    return false;
  }
  if (paging_stage != paging_stage_e::IDLE) {
    log_paging_decision(
        seid, "try_begin_paging", false, stage_before, paging_stage,
        upCnx_state, paging_armed, n4_procedures_in_flight != 0,
        n4_procedures_in_flight);
    return false;
  }
  if (paging_in_flight) {
    log_paging_decision(
        seid, "try_begin_paging", false, stage_before, paging_stage,
        upCnx_state, paging_armed, n4_procedures_in_flight != 0,
        n4_procedures_in_flight);
    return false;
  }
  // Stale N4 procedures are removed by the caller beforehand, see
  // smf_context::remove_stale_n4_procedures()
  if (n4_procedures_in_flight != 0) {
    log_paging_decision(
        seid, "try_begin_paging", false, stage_before, paging_stage,
        upCnx_state, paging_armed, n4_procedures_in_flight != 0,
        n4_procedures_in_flight);
    return false;
  }
  paging_in_flight = true;
  paging_stage     = paging_stage_e::AWAITING_UPLINK_N4_RSP;
  log_paging_decision(
      seid, "try_begin_paging", true, stage_before, paging_stage, upCnx_state,
      paging_armed, n4_procedures_in_flight != 0, n4_procedures_in_flight);
  return true;
}

//------------------------------------------------------------------------------
bool smf_pdu_session::commit_paging_activating() {
  std::unique_lock lock(m_pdu_session_mutex);
  const paging_stage_e stage_before = paging_stage;
  if (paging_stage != paging_stage_e::AWAITING_UPLINK_N4_RSP) {
    log_paging_decision(
        seid, "commit_paging_activating", false, stage_before, paging_stage,
        upCnx_state, paging_armed, n4_procedures_in_flight != 0,
        n4_procedures_in_flight);
    return false;
  }
  upCnx_state  = upCnx_state_e::UPCNX_STATE_ACTIVATING;
  paging_stage = paging_stage_e::AWAITING_N2_SETUP_RSP;
  log_paging_decision(
      seid, "commit_paging_activating", true, stage_before, paging_stage,
      upCnx_state, paging_armed, n4_procedures_in_flight != 0,
      n4_procedures_in_flight);
  return true;
}

//------------------------------------------------------------------------------
void smf_pdu_session::commit_paging_activated() {
  std::unique_lock lock(m_pdu_session_mutex);
  upCnx_state      = upCnx_state_e::UPCNX_STATE_ACTIVATED;
  paging_stage     = paging_stage_e::IDLE;
  paging_in_flight = false;
  paging_armed     = false;  // the downlink N4 modification removed the rules
  paging_trxn_id   = 0;
}

//------------------------------------------------------------------------------
bool smf_pdu_session::try_begin_activation(bool& n4_busy) {
  std::unique_lock lock(m_pdu_session_mutex);
  const paging_stage_e stage_before = paging_stage;
  n4_busy                           = false;

  if (paging_stage == paging_stage_e::AWAITING_UPLINK_N4_RSP ||
      paging_stage == paging_stage_e::AWAITING_DOWNLINK_N4_RSP) {
    // One of our own N4 procedures is outstanding. No staleness escape here:
    // it would admit a second live procedure on the same PFCP session, two
    // owners mutating the same edge IDs under the same F-TEID key.
    n4_busy = true;
    log_paging_decision(
        seid, "try_begin_activation", false, stage_before, paging_stage,
        upCnx_state, paging_armed, n4_busy, n4_procedures_in_flight);
    return false;
  }
  if (upCnx_state != upCnx_state_e::UPCNX_STATE_ACTIVATING) {
    // The ordinary establishment fall-through, so n4_busy stays false;
    // setting it here would answer every PDU session establishment with
    // 200 OK DEACTIVATED.
    log_paging_decision(
        seid, "try_begin_activation", false, stage_before, paging_stage,
        upCnx_state, paging_armed, n4_busy, n4_procedures_in_flight);
    return false;
  }
  // DEACTIVATED with a rule armed is not accepted: there a response left
  // over from an earlier page (the UE has gone idle again and a fresh paging
  // PDR and FAR are armed) would pass for this cycle's, and the downlink N4
  // modification would remove the new rules and program the old gNB F-TEID.
  // Every legitimate arrival is ACTIVATING, set either before the N1N2
  // message transfer or on entry to handle_service_request().
  if (paging_armed) paging_stage = paging_stage_e::AWAITING_DOWNLINK_N4_RSP;
  log_paging_decision(
      seid, "try_begin_activation", true, stage_before, paging_stage,
      upCnx_state, paging_armed, n4_busy, n4_procedures_in_flight);
  // The N2 response has come: the page no longer needs its guard timer
  const timer_id_t guard =
      std::exchange(paging_n2_wait_timer, ITTI_INVALID_TIMER_ID);
  lock.unlock();
  remove_paging_n2_wait_timer(guard);
  return true;
}

//------------------------------------------------------------------------------
void smf_pdu_session::end_paging(bool keep_armed) {
  // Abandons the cycle; keep_armed leaves the paging rules on the UPF so the
  // next downlink packet still reports.
  std::unique_lock lock(m_pdu_session_mutex);
  paging_in_flight = false;
  paging_stage     = paging_stage_e::IDLE;
  paging_trxn_id   = 0;
  if (!keep_armed) paging_armed = false;
  const timer_id_t guard =
      std::exchange(paging_n2_wait_timer, ITTI_INVALID_TIMER_ID);
  lock.unlock();
  remove_paging_n2_wait_timer(guard);
}

//------------------------------------------------------------------------------
bool smf_pdu_session::try_abandon_paging_n2_wait(uint64_t trxn_id) {
  // Compare-and-set: try_begin_activation() runs on the HTTP/2 thread
  std::unique_lock lock(m_pdu_session_mutex);
  const paging_stage_e stage_before = paging_stage;
  if (paging_stage != paging_stage_e::AWAITING_N2_SETUP_RSP ||
      paging_trxn_id != trxn_id) {
    log_paging_decision(
        seid, "try_abandon_paging_n2_wait", false, stage_before, paging_stage,
        upCnx_state, paging_armed, n4_procedures_in_flight != 0,
        n4_procedures_in_flight);
    return false;
  }
  upCnx_state  = upCnx_state_e::UPCNX_STATE_DEACTIVATED;
  paging_stage = paging_stage_e::IDLE;
  // paging_in_flight stays set: no new page while the caller clears the edges
  log_paging_decision(
      seid, "try_abandon_paging_n2_wait", true, stage_before, paging_stage,
      upCnx_state, paging_armed, n4_procedures_in_flight != 0,
      n4_procedures_in_flight);
  const timer_id_t guard =
      std::exchange(paging_n2_wait_timer, ITTI_INVALID_TIMER_ID);
  lock.unlock();
  remove_paging_n2_wait_timer(guard);
  return true;
}

//------------------------------------------------------------------------------
bool smf_pdu_session::try_abandon_service_request_activation() {
  std::unique_lock lock(m_pdu_session_mutex);
  const paging_stage_e stage_before = paging_stage;
  if (upCnx_state != upCnx_state_e::UPCNX_STATE_ACTIVATING ||
      paging_stage != paging_stage_e::IDLE) {
    log_paging_decision(
        seid, "try_abandon_service_request_activation", false, stage_before,
        paging_stage, upCnx_state, paging_armed, n4_procedures_in_flight != 0,
        n4_procedures_in_flight);
    return false;
  }
  // No N4 was sent for this activation and the paging rule has not reported,
  // so it stays armed as it is
  upCnx_state = upCnx_state_e::UPCNX_STATE_DEACTIVATED;
  log_paging_decision(
      seid, "try_abandon_service_request_activation", true, stage_before,
      paging_stage, upCnx_state, paging_armed, n4_procedures_in_flight != 0,
      n4_procedures_in_flight);
  return true;
}

//------------------------------------------------------------------------------
paging_stage_e smf_pdu_session::get_paging_stage() const {
  std::shared_lock lock(m_pdu_session_mutex);
  return paging_stage;
}

//------------------------------------------------------------------------------
bool smf_pdu_session::is_paging_armed() const {
  std::shared_lock lock(m_pdu_session_mutex);
  return paging_armed;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_paging_armed(bool armed) {
  std::unique_lock lock(m_pdu_session_mutex);
  paging_armed = armed;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_paging_trxn_id(uint64_t trxn_id) {
  std::unique_lock lock(m_pdu_session_mutex);
  paging_trxn_id = trxn_id;
}

//------------------------------------------------------------------------------
bool smf_pdu_session::set_paging_n2_wait_timer(
    timer_id_t timer_id, uint64_t trxn_id) {
  std::unique_lock lock(m_pdu_session_mutex);
  // The N2 response, or a failure, may already have closed this stage
  if (paging_stage != paging_stage_e::AWAITING_N2_SETUP_RSP ||
      paging_trxn_id != trxn_id) {
    return false;
  }
  const timer_id_t previous = std::exchange(paging_n2_wait_timer, timer_id);
  lock.unlock();
  remove_paging_n2_wait_timer(previous);
  return true;
}

//------------------------------------------------------------------------------
bool smf_pdu_session::take_paging_n2_wait_timer(
    timer_id_t timer_id, uint64_t& trxn_id) {
  std::unique_lock lock(m_pdu_session_mutex);
  if (timer_id == ITTI_INVALID_TIMER_ID || paging_n2_wait_timer != timer_id) {
    return false;
  }
  paging_n2_wait_timer = ITTI_INVALID_TIMER_ID;
  trxn_id              = paging_trxn_id;
  return true;
}

//------------------------------------------------------------------------------
uint64_t smf_pdu_session::get_paging_trxn_id() const {
  std::shared_lock lock(m_pdu_session_mutex);
  return paging_trxn_id;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_ho_state(const ho_state_e& state) {
  Logger::smf_app().info(
      "Set HOState to %s", ho_state_e2str.at(static_cast<int>(state)).c_str());
  std::unique_lock lock(m_pdu_session_mutex);
  ho_state = state;
}

//------------------------------------------------------------------------------
ho_state_e smf_pdu_session::get_ho_state() const {
  std::shared_lock lock(m_pdu_session_mutex);
  return ho_state;
}

//------------------------------------------------------------------------------
pdu_session_type_t smf_pdu_session::get_pdu_session_type() const {
  return pdu_session_type;
}

//------------------------------------------------------------------------------
void smf_pdu_session::terminate_policy_association() {
  // Claim the association before sending, so a teardown path that reaches this
  // session afterwards finds nothing left to delete rather than sending a
  // second DELETE for an association the PCF has already dropped. The claim is
  // made under the session lock because the paths that reach this run on
  // different threads: the SBI workers handling the Release SM Context Request
  // and a colliding INITIAL_REQUEST, and TASK_SMF_APP handling the last expiry
  // of T3592.
  std::shared_ptr<n7::policy_association> policy;
  {
    std::unique_lock lock(m_pdu_session_mutex);
    policy.swap(policy_ptr);
  }
  if (!policy) return;

  if (policy->pcf_location.empty()) {
    Logger::smf_n7().warn(
        "SM Policy Association (Id %lu) has no PCF location, cannot terminate "
        "it at the PCF",
        policy->id);
    return;
  }

  oai::_3gpp::model::SmPolicyDeleteData delete_data;
  // TODO set data such as release cause, usage reports etc
  if (n7::smf_n7::get_instance().remove_sm_policy_association(
          *policy, delete_data) != n7::sm_policy_status_code::OK) {
    Logger::smf_n7().warn(
        "Could not terminate the SM Policy Association at the PCF (%s)",
        policy->pcf_location.c_str());
  }
}

//------------------------------------------------------------------------------
std::shared_ptr<session_handler> smf_pdu_session::get_session_handler() const {
  return m_session_handler;
}

//-----------------------------------------------------------------------------
std::string smf_pdu_session::get_dnn() const {
  return dnn;
}

//-----------------------------------------------------------------------------
snssai_t smf_pdu_session::get_snssai() const {
  return snssai;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_dnn(const std::string& d) {
  dnn = d;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_snssai(const snssai_t s) {
  snssai = s;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_pending_n11_msg(
    const std::shared_ptr<itti_sbi_msg>& msg) {
  pending_n11_msg = msg;
}

//------------------------------------------------------------------------------
void smf_pdu_session::get_pending_n11_msg(
    std::shared_ptr<itti_sbi_msg>& msg) const {
  msg = pending_n11_msg;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_number_retransmission_T3591(const uint8_t& n) {
  number_retransmission_T3591 = n;
}

//------------------------------------------------------------------------------
void smf_pdu_session::get_number_retransmission_T3591(uint8_t& n) const {
  n = number_retransmission_T3591;
}

//------------------------------------------------------------------------------
uint8_t smf_pdu_session::get_number_retransmission_T3591() const {
  return number_retransmission_T3591;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_number_retransmission_T3592(const uint8_t& n) {
  number_retransmission_T3592 = n;
}

//------------------------------------------------------------------------------
void smf_pdu_session::get_number_retransmission_T3592(uint8_t& n) const {
  n = number_retransmission_T3592;
}

//------------------------------------------------------------------------------
uint8_t smf_pdu_session::get_number_retransmission_T3592() const {
  return number_retransmission_T3592;
}

const std::vector<pfcp::framed_route_t>& smf_pdu_session::get_ipv4_frame_route()
    const {
  return ipv4_frame_route;
}

void smf_pdu_session::add_ipv4_frame_route(
    const pfcp::framed_route_t& ipv4_fr) {
  smf_pdu_session::ipv4_frame_route.push_back(ipv4_fr);
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_amf_addr(const std::string& addr) {
  amf_addr = addr;
}

//------------------------------------------------------------------------------
void smf_pdu_session::get_amf_addr(std::string& addr) const {
  addr = amf_addr;
}

//------------------------------------------------------------------------------
std::string smf_pdu_session::get_amf_addr() const {
  return amf_addr;
}

//------------------------------------------------------------------------------
void smf_pdu_session::set_amf_status_uri(const std::string& status_uri) {
  amf_status_uri = status_uri;
}

//------------------------------------------------------------------------------
void smf_pdu_session::get_amf_status_uri(std::string& status_uri) const {
  status_uri = amf_status_uri;
}

//------------------------------------------------------------------------------
std::string smf_pdu_session::get_amf_status_uri() const {
  return amf_status_uri;
}

//------------------------------------------------------------------------------
void session_management_subscription::insert_dnn_configuration(
    const std::string& dnn,
    std::shared_ptr<dnn_configuration_t>& dnn_configuration) {
  std::unique_lock lock(m_mutex);
  dnn_configurations.insert(
      std::pair<std::string, std::shared_ptr<dnn_configuration_t>>(
          dnn, dnn_configuration));
}

//------------------------------------------------------------------------------
void session_management_subscription::find_dnn_configuration(
    const std::string& dnn,
    std::shared_ptr<dnn_configuration_t>& dnn_configuration) const {
  Logger::smf_app().info("Find DNN configuration with DNN %s", dnn.c_str());
  std::shared_lock lock(m_mutex);
  if (dnn_configurations.count(dnn) > 0) {
    dnn_configuration = dnn_configurations.at(dnn);
  }
}

//------------------------------------------------------------------------------
bool session_management_subscription::dnn_configuration(
    const std::string& dnn) const {
  std::shared_lock lock(m_mutex);
  if (dnn_configurations.count(dnn) > 0) {
    return true;
  } else {
    return false;
  }
}

//------------------------------------------------------------------------------
void smf_context::insert_procedure(std::shared_ptr<smf_procedure>& sproc) {
  std::unique_lock<std::recursive_mutex> lock(m_context);
  pending_procedures.push_back(sproc);
  // Keeps n4_procedures_in_flight equal to the number of registered
  // smf_session_procedures. n4_session_restore_procedure derives from
  // smf_procedure only, so the cast skips it, which is what we want.
  if (auto session_proc =
          std::dynamic_pointer_cast<smf_session_procedure>(sproc)) {
    if (session_proc->sps) session_proc->sps->n4_in_flight_inc();
  }
}

//------------------------------------------------------------------------------
bool smf_context::find_procedure(
    const uint64_t& trxn_id, std::shared_ptr<smf_procedure>& proc) {
  std::unique_lock<std::recursive_mutex> lock(m_context);
  auto found = std::find_if(
      pending_procedures.begin(), pending_procedures.end(),
      [trxn_id](const std::shared_ptr<smf_procedure>& i) -> bool {
        return i->trxn_id == trxn_id;
      });
  if (found != pending_procedures.end()) {
    proc = *found;
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
void smf_context::remove_procedure(smf_procedure* proc) {
  std::unique_lock<std::recursive_mutex> lock(m_context);
  auto found = std::find_if(
      pending_procedures.begin(), pending_procedures.end(),
      [proc](const std::shared_ptr<smf_procedure>& i) {
        return i.get() == proc;
      });
  if (found != pending_procedures.end()) {
    // Mirror of insert_procedure, before the erase: erasing invalidates the
    // iterator and drops the container's reference to the procedure.
    if (auto session_proc =
            std::dynamic_pointer_cast<smf_session_procedure>(*found)) {
      if (session_proc->sps) session_proc->sps->n4_in_flight_dec();
    }
    pending_procedures.erase(found);
  }
}

//------------------------------------------------------------------------------
void smf_context::remove_stale_n4_procedures(
    const std::shared_ptr<smf_pdu_session>& sp) {
  // Held across the check and the removal: no procedure can be registered in
  // between
  std::unique_lock<std::recursive_mutex> lock(m_context);
  if (!sp->n4_in_flight_is_stale()) return;
  std::vector<std::shared_ptr<smf_procedure>> stale = {};
  for (const auto& proc : pending_procedures) {
    auto session_proc = std::dynamic_pointer_cast<smf_session_procedure>(proc);
    if (session_proc && (session_proc->sps == sp)) stale.push_back(proc);
  }
  for (const auto& proc : stale) {
    Logger::smf_app().warn(
        "SEID " SEID_FMT
        ": no N4 response after %u s, timing out procedure "
        "(transaction %" PRIu64 ")",
        sp->seid, PAGING_STALE_SECONDS, proc->trxn_id);
    remove_procedure(proc.get());
  }
}

//------------------------------------------------------------------------------
void smf_context::handle_itti_msg(
    itti_n4_session_establishment_response& seresp) {
  std::shared_ptr<smf_procedure> proc = {};
  if (find_procedure(seresp.trxn_id, proc)) {
    Logger::smf_app().debug(
        "Received N4 Session Establishment Response sender teid " TEID_FMT
        "  pfcp_tx_id %" PRIX64 "",
        seresp.seid, seresp.trxn_id);
    smf_procedure_code res = proc->handle_itti_msg(seresp, shared_from_this());
    if (res != smf_procedure_code::CONTINUE) {
      std::shared_ptr<session_create_sm_context_procedure> proc_session_create =
          std::static_pointer_cast<session_create_sm_context_procedure>(proc);
      send_pdu_session_create_response(
          proc_session_create->n11_triggered_pending, proc_session_create->sps);
      remove_procedure(proc.get());
    }
  } else {
    Logger::smf_app().debug(
        "Received N4 Session Establishment Response sender teid " TEID_FMT
        "  pfcp_tx_id %" PRIX64 ", smf_procedure not found, discarded!",
        seresp.seid, seresp.trxn_id);
  }
}

//------------------------------------------------------------------------------
void smf_context::handle_itti_msg(
    itti_n4_session_modification_response& smresp) {
  std::shared_ptr<smf_procedure> proc = {};
  if (find_procedure(smresp.trxn_id, proc)) {
    Logger::smf_app().debug(
        "Received N4 Session Modification Response sender teid " TEID_FMT
        "  pfcp_tx_id %" PRIX64 " ",
        smresp.seid, smresp.trxn_id);
    smf_procedure_code res = proc->handle_itti_msg(smresp, shared_from_this());
    if (res != smf_procedure_code::CONTINUE) {
      auto proc_session_update =
          std::dynamic_pointer_cast<session_update_sm_context_procedure>(proc);
      if (proc_session_update) {
        send_pdu_session_update_response(
            proc_session_update->n11_trigger,
            proc_session_update->n11_triggered_pending,
            proc_session_update->session_procedure_type,
            proc_session_update->sps,
            proc_session_update->partial_success_report);
      }
      // Unconditional: this is what keeps the N4 in-flight count balanced,
      // whatever the concrete type of the procedure.
      remove_procedure(proc.get());
    }
  } else {
    Logger::smf_app().debug(
        "Received N4 Session Modification Response sender teid " TEID_FMT
        "  pfcp_tx_id %" PRIX64 ", smf_procedure not found, discarded!",
        smresp.seid, smresp.trxn_id);
  }
  Logger::smf_app().info("Handle N4 Session Modification Response");
}

//------------------------------------------------------------------------------
void smf_context::handle_itti_msg(itti_n4_session_deletion_response& sdresp) {
  std::shared_ptr<smf_procedure> proc = {};
  if (find_procedure(sdresp.trxn_id, proc)) {
    Logger::smf_app().debug(
        "Received N4 Session Deletion Response sender teid " TEID_FMT
        "  pfcp_tx_id %" PRIX64 " ",
        sdresp.seid, sdresp.trxn_id);
    smf_procedure_code res = proc->handle_itti_msg(sdresp, shared_from_this());
    if (res != smf_procedure_code::CONTINUE) {
      auto proc_session_delete =
          std::static_pointer_cast<session_release_sm_context_procedure>(proc);
      send_pdu_session_release_response(
          proc_session_delete->n11_trigger,
          proc_session_delete->n11_triggered_pending,
          proc_session_delete->session_procedure_type,
          proc_session_delete->sps);
      // Once released (Release SM Context Request), the SM context reference
      // must not resolve to a later session with the same PDU Session ID
      if ((res == smf_procedure_code::OK) &&
          (proc_session_delete->session_procedure_type ==
           session_management_procedures_type_e::DEREGISTRATION_UE_INITIATED)) {
        try {
          smf_app_inst->remove_scid_2_smf_context((scid_t) std::stoul(
              proc_session_delete->n11_trigger->scid, nullptr, 10));
        } catch (const std::exception& e) {
          Logger::smf_app().warn(
              "Invalid SMF Context ID %s",
              proc_session_delete->n11_trigger->scid.c_str());
        }
      }
      remove_procedure(proc.get());
    }
  } else {
    Logger::smf_app().debug(
        "Received N4 Session Deletion Response sender teid " TEID_FMT
        "  pfcp_tx_id %" PRIX64 ", smf_procedure not found, discarded!",
        sdresp.seid, sdresp.trxn_id);
  }

  Logger::smf_app().info("Handle N4 Session Deletion Response");
}

//------------------------------------------------------------------------------
void smf_context::handle_itti_msg(
    std::shared_ptr<itti_n4_session_report_request>& req) {
  std::shared_ptr<smf_pdu_session> sp = {};
  const bool session_found = find_pdu_session_from_seid(req->seid, sp);

  pfcp::report_type_t report_type;
  const bool report_type_present = req->pfcp_ies.get(report_type);

  // Acknowledge the Session Report Request immediately and exactly once,
  // whatever the (bitfield) Report Type carries and even when that mandatory
  // IE is absent, otherwise the UPF retransmits the report.
  std::shared_ptr<itti_n4_session_report_response> n4_report_ack =
      std::make_shared<itti_n4_session_report_response>(
          TASK_SMF_APP, TASK_SMF_N4);
  // The PFCP header carries the SEID allocated by the UPF, not our own
  n4_report_ack->seid       = session_found ? sp->up_fseid.seid : 0;
  n4_report_ack->trxn_id    = req->trxn_id;
  n4_report_ack->r_endpoint = req->r_endpoint;

  pfcp::cause_t cause = {};
  if (!session_found) {
    cause.cause_value = pfcp::CAUSE_VALUE_SESSION_CONTEXT_NOT_FOUND;
    Logger::smf_app().warn(
        "PFCP_SESSION_REPORT_REQUEST: no PDU session found for SEID " SEID_FMT,
        req->seid);
  } else if (!report_type_present) {
    cause.cause_value                 = pfcp::CAUSE_VALUE_MANDATORY_IE_MISSING;
    pfcp::offending_ie_t offending_ie = {};
    offending_ie.offending_ie         = PFCP_IE_REPORT_TYPE;
    n4_report_ack->pfcp_ies.set(offending_ie);
    Logger::smf_app().warn(
        "PFCP_SESSION_REPORT_REQUEST: missing Report Type IE, SEID " SEID_FMT,
        req->seid);
  } else {
    cause.cause_value = pfcp::CAUSE_VALUE_REQUEST_ACCEPTED;
  }
  n4_report_ack->pfcp_ies.set(cause);

  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_N4",
      n4_report_ack->get_msg_name());
  if (RETURNok != itti_inst->send_msg(n4_report_ack)) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_N4",
        n4_report_ack->get_msg_name());
    // Carry on: the report itself still has to be processed
  }

  if (report_type_present) {
    pfcp::pdr_id_t pdr_id;
    // Downlink Data Report
    if (report_type.dldr) {
      pfcp::downlink_data_report data_report;
      if (req->pfcp_ies.get(data_report)) {
        if (data_report.get(pdr_id)) {
          // The acknowledgement has already gone out above. Report Type is
          // a bitfield, so leave this block by breaking rather than by
          // returning: the other report types still have to be processed.
          do {
            if (!session_found) break;
            if (!smf_cfg->smf()->get_paging().enable()) {
              Logger::smf_app().debug(
                  "Paging disabled; DLDR acknowledged and ignored");
              break;
            }
            // Sanity check only: with one session-wide paging PDR, the PDR ID
            // carries no QoS flow information
            pfcp::pdr_id_t armed_pdr_id = {};
            pfcp::far_id_t armed_far_id = {};
            sp->get_session_handler()->get_paging_rule_ids(
                armed_pdr_id, armed_far_id);
            if (!sp->is_paging_armed() ||
                armed_pdr_id.rule_id != pdr_id.rule_id) {
              Logger::smf_app().warn(
                  "DLDR for PDR ID %d does not match the armed paging PDR ID "
                  "%d (armed %d); ignoring",
                  pdr_id.rule_id, armed_pdr_id.rule_id, sp->is_paging_armed());
              break;
            }
            // Nothing else times out an N4 response: without this, one lost
            // response would leave the session unpageable for good
            remove_stale_n4_procedures(sp);
            // A duplicate DLDR is normal - the UPF retransmits its report
            // until it is answered - so gate on a compare-and-set.
            if (!sp->try_begin_paging()) {
              Logger::smf_app().info(
                  "DLDR received but a page is already in flight, or the "
                  "session is not DEACTIVATED, or an N4 procedure is "
                  "outstanding; acknowledged and ignored");
              break;
            }
            Logger::smf_app().info(
                "Paging: starting a network-triggered service request for "
                "SEID " SEID_FMT,
                sp->seid);
            auto proc = std::make_shared<
                session_network_triggered_service_request_procedure>(sp);
            std::shared_ptr<smf_procedure> sproc = proc;
            // Registered before run(): that is what keeps the N4 in-flight
            // count balanced
            insert_procedure(sproc);
            sp->set_paging_trxn_id(proc->trxn_id);
            if (proc->run(shared_from_this()) == smf_procedure_code::ERROR) {
              Logger::smf_app().error(
                  "Paging: could not start the network-triggered service "
                  "request");
              // Otherwise the in-flight count sticks and the session never
              // pages again
              remove_procedure(sproc.get());
              sp->end_paging(/* keep_armed = */ true);
            }
          } while (false);
        }
      }
    }
    // Usage Report
    if (report_type.usar) {
      // TODO
      pfcp::usage_report_within_pfcp_session_report_request ur;
      if (req->pfcp_ies.get(ur)) {
        pfcp::volume_measurement_t vm;
        pfcp::duration_measurement_t dm;
        pfcp::ur_seqn_t seqn;
        pfcp::usage_report_trigger_t trig;

        if (ur.get(vm)) {
          Logger::smf_app().info("\t\t SEID            -> %lld", req->seid);
          if (ur.get(seqn))
            Logger::smf_app().info("\t\t UR-SEQN         -> %ld", seqn.ur_seqn);
          if (ur.get(trig))
            if (trig.perio)
              Logger::smf_app().info(
                  "\t\t Trigger         -> Periodic Reporting");
          if (trig.timqu)
            Logger::smf_app().info("\t\t Trigger         -> Time Quota");
          if (trig.timth)
            Logger::smf_app().info("\t\t Trigger         -> Time Threshold");
          if (trig.volqu)
            Logger::smf_app().info("\t\t Trigger         -> Volume Quota");
          if (trig.volth)
            Logger::smf_app().info("\t\t Trigger         -> Volume Threshold");
          if (ur.get(dm))
            Logger::smf_app().info("\t\t Duration        -> %ld", dm.duration);
          Logger::smf_app().info("\t\t NoP    Total    -> %lld", vm.total_nop);
          Logger::smf_app().info("\t\t        Uplink   -> %lld", vm.uplink_nop);
          Logger::smf_app().info(
              "\t\t        Downlink -> %lld", vm.downlink_nop);
          Logger::smf_app().info(
              "\t\t Volume Total    -> %lld", vm.total_volume);
          Logger::smf_app().info(
              "\t\t        Uplink   -> %lld", vm.uplink_volume);
          Logger::smf_app().info(
              "\t\t        Downlink -> %lld", vm.downlink_volume);
        }

        // Trigger QoS Monitoring Event report notification
        std::shared_ptr<smf_context> pc = {};
        if (smf_app_inst->seid_2_smf_context(req->seid, pc)) {
          // TODO:
          oai::_3gpp::model::SmfEventNotification ev_notif = {};
          oai::_3gpp::model::UsageReport ur_model          = {};
          if (ur.get(vm)) {
            ur_model.setSEndID(req->seid);
            if (ur.get(seqn)) ur_model.seturSeqN(seqn.ur_seqn);
            if (ur.get(dm)) ur_model.setDuration(dm.duration);
            ur_model.setTotNoP(vm.total_nop);
            ur_model.setUlNoP(vm.uplink_nop);
            ur_model.setDlNoP(vm.downlink_nop);
            ur_model.setTotVol(vm.total_volume);
            ur_model.setUlVol(vm.uplink_volume);
            ur_model.setDlVol(vm.downlink_volume);
          }
          if (ur.usage_report_trigger.first)
            ur_model.setURTrigger(ur.usage_report_trigger.second);

          ev_notif.setUsageReport(ur_model);
          pc->trigger_qos_monitoring(req->seid, ev_notif, 1);

        } else {
          Logger::smf_app().debug(
              "No SFM context found for SEID " TEID_FMT
              ". Unable to notify QoS Monitoring Event Report.",
              req->seid);
        }
      }
    }
    // Error Indication Report
    if (report_type.erir) {
      // TODO
      Logger::smf_app().debug(
          "PFCP_SESSION_REPORT_REQUEST/Error Indication Report");
    }
    // User Plane Inactivity Report
    if (report_type.upir) {
      // TODO
      Logger::smf_app().debug(
          "PFCP_SESSION_REPORT_REQUEST/User Plane Inactivity Report");
    }
  }
}

//------------------------------------------------------------------------------
std::string smf_context::toString() const {
  std::unique_lock<std::recursive_mutex> lock(m_context);
  std::string s = {};
  s.append("\n");
  s.append("SMF CONTEXT:\n");
  s.append("SUPI:\t\t\t\t").append(supi.c_str()).append("\n");
  s.append("PDU SESSION:\t\t\t\t").append("\n");
  for (auto it : pdu_sessions) {
    s.append(it.second->toString());
    s.append("\n");
  }
  return s;
}

//------------------------------------------------------------------------------
void smf_context::get_default_qos(
    const snssai_t& snssai, const std::string& dnn,
    subscribed_default_qos_t& default_qos) {
  Logger::smf_app().info(
      "Get default QoS for a PDU Session, key %d", (uint8_t) snssai.sst);
  // get the default QoS profile
  std::shared_ptr<session_management_subscription> ss = {};
  std::shared_ptr<dnn_configuration_t> sdc            = {};
  find_dnn_subscription(snssai, ss);

  if (nullptr != ss) {
    ss->find_dnn_configuration(dnn, sdc);
    if (nullptr != sdc) {
      default_qos = sdc->_5g_qos_profile;
    }
  }
}

//------------------------------------------------------------------------------
void smf_context::get_session_ambr(
    oai::nas::SessionAmbr& session_ambr, const snssai_t& snssai,
    const std::string& dnn) {
  Logger::smf_app().debug(
      "Get AMBR info from the subscription information (DNN %s)", dnn.c_str());

  std::shared_ptr<session_management_subscription> ss = {};
  std::shared_ptr<dnn_configuration_t> sdc            = {};
  find_dnn_subscription(snssai, ss);

  // set default value in case of error
  session_ambr.SetSessionAmbrForDownlink(1);
  session_ambr.SetUnitForDownlink(
      kBitRateUnitValueIsIncrementedInMultiplesOf1Mbps);
  session_ambr.SetSessionAmbrForUplink(1);
  session_ambr.SetUnitForUplink(
      kBitRateUnitValueIsIncrementedInMultiplesOf1Mbps);

  if (nullptr != ss) {
    ss->find_dnn_configuration(dnn, sdc);
    if (nullptr != sdc) {
      bitrate_unit_e ambr_dl_unit, ambr_ul_unit;
      uint16_t ambr_dl_value, ambr_ul_value;

      BitRate bit_rate = {};
      bit_rate.unit    = kBitRateUnitValueIsIncrementedInMultiplesOf1Mbps;
      bit_rate.value   = 1;
      if (!parse_bitrate_string(sdc->session_ambr.downlink, bit_rate)) {
        Logger::smf_app().warn(
            "Could not set AMBR downlink value, use default value");
      }
      session_ambr.SetUnitForDownlink(bit_rate.unit);
      session_ambr.SetSessionAmbrForDownlink(bit_rate.value);

      bit_rate.unit  = kBitRateUnitValueIsIncrementedInMultiplesOf1Mbps;
      bit_rate.value = 1;
      if (parse_bitrate_string(sdc->session_ambr.uplink, bit_rate)) {
        session_ambr.SetUnitForUplink(bit_rate.unit);
        session_ambr.SetSessionAmbrForUplink(bit_rate.value);
      } else {
        Logger::smf_app().warn(
            "Could not set AMBR uplink value, use default value");
      }
    }
  } else {
    Logger::smf_app().warn(
        "Could not get default info from the subscription information for AMBR "
        "Dl/UL value, use default 1 MBPS");
  }

  Logger::smf_app().error(
      "AMBR info from the subscription information, Downlink 0x%x, Uplink "
      "0x%x",
      session_ambr.GetSessionAmbrForDownlink(),
      session_ambr.GetUnitForDownlink());
}

//------------------------------------------------------------------------------
void smf_context::get_session_ambr(
    session_ambr_t& session_ambr, const snssai_t& snssai,
    const std::string& dnn) {
  Logger::smf_app().debug(
      "Get AMBR info from the subscription information (DNN %s)", dnn.c_str());

  std::shared_ptr<session_management_subscription> ss = {};
  std::shared_ptr<dnn_configuration_t> sdc            = {};
  find_dnn_subscription(snssai, ss);

  if (nullptr != ss) {
    ss->find_dnn_configuration(dnn, sdc);
    if (nullptr != sdc) {
      session_ambr = sdc->session_ambr;
    }
  } else {
    Logger::smf_app().warn(
        "Could not get default info from the subscription information for AMBR "
        "Dl/UL value, use default 1 MBPS");
  }
}

//------------------------------------------------------------------------------
// The SMF configuration (DNN) or the subscription is limited to IPv4 only
// (TS 24.501 6.4.1.3): the DNN is when it is IPv4 or has no IPv6 prefix to
// allocate from, the subscription is when neither its default nor its allowed
// session types include IPv6 (TS 29.503 PduSessionTypes)
static bool is_ipv4_only(
    const std::string& dnn, const std::shared_ptr<dnn_configuration_t>& sdc) {
  const auto cfg_dnn = smf_cfg->dnns.find(dnn);
  if ((cfg_dnn != smf_cfg->dnns.end()) &&
      ((cfg_dnn->second.pdu_session_type.pdu_session_type ==
        PDU_SESSION_TYPE_E_IPV4) ||
       (cfg_dnn->second.paa_pool6_prefix_len == 0) ||
       IN6_IS_ADDR_UNSPECIFIED(&cfg_dnn->second.paa_pool6_prefix)))
    return true;
  if (nullptr == sdc) return false;
  std::vector<pdu_session_type_t> subscribed_types =
      sdc->pdu_session_types.allowed_session_types;
  subscribed_types.push_back(sdc->pdu_session_types.default_session_type);
  for (const auto& t : subscribed_types) {
    if ((t.pdu_session_type == PDU_SESSION_TYPE_E_IPV6) ||
        (t.pdu_session_type == PDU_SESSION_TYPE_E_IPV4V6))
      return false;
  }
  return true;
}

//------------------------------------------------------------------------------
void smf_context::handle_pdu_session_create_sm_context_request(
    std::shared_ptr<itti_sbi_create_sm_context_request> smreq) {
  Logger::smf_app().info(
      "Handle a PDU Session Create SM Context Request message from AMF (HTTP "
      "version %d)",
      smreq->http_version);

  std::string n1_sm_message = {};
  std::string n1_sm_msg_hex = {};
  bool request_accepted     = true;

  // Get necessary information
  std::string dnn         = smreq->req.get_dnn();
  snssai_t snssai         = smreq->req.get_snssai();
  uint32_t pdu_session_id = smreq->req.get_pdu_session_id();

  // Check the validity of the UE request, if valid send PDU Session
  // Accept, otherwise send PDU Session Reject to AMF
  if (!verify_sm_context_request(smreq)) {
    Logger::smf_app().warn(
        "Received a PDU Session Create SM Context Request, the request is not "
        "valid!");
    send_pdu_session_establishment_response_reject(
        smreq, k5gsmCauseUserAuthenticationOrAuthorizationFailed,
        pdu_session_application_error_e::
            PDU_SESSION_APPLICATION_ERROR_SUBSCRIPTION_DENIED,
        http_status_code::UNAUTHORIZED);
    // TODO:
    // SMF unsubscribes to the modifications of Session Management Subscription
    // data for (SUPI, DNN, S-NSSAI)  using Nudm_SDM_Unsubscribe()
    return;
  }

  // Store HttpResponse and session-related information to be used when
  // receiving the response from UPF
  auto sm_context_resp_pending =
      std::make_shared<itti_sbi_create_sm_context_response>(
          TASK_SMF_APP, TASK_SMF_SBI, smreq->pid);

  // Assign necessary information for the response
  xgpp_conv::create_sm_context_response_from_ctx_request(
      smreq, sm_context_resp_pending);

  // Create PDU session if not exist
  auto sp       = std::make_shared<smf_pdu_session>();
  bool find_pdu = find_pdu_session(pdu_session_id, sp);

  if (!find_pdu) {
    Logger::smf_app().debug("Create a new PDU session");
    sp = std::make_shared<smf_pdu_session>(pdu_session_id);
    sp->pdu_session_type.pdu_session_type = smreq->req.get_pdu_session_type();
    auto type = pdu_session_type_e(sp->pdu_session_type.pdu_session_type);
    sp->m_session_handler = std::make_shared<session_handler>(type);
    sp->set_dnn(dnn);
    sp->set_snssai(snssai);
    add_pdu_session(pdu_session_id, sp);
  } else {
    Logger::smf_app().warn("PDU session is already existed!");
  }

  // TODO: if "Integrity Protection is required", check UE Integrity Protection
  // Maximum Data Rate
  // TODO: (Optional) Secondary authentication/authorization

  // PCO, section 6.2.4.2, TS 24.501
  // If the UE wants to use DHCPv4 for IPv4 address assignment, it shall
  // indicate that to the network within the Extended  protocol configuration
  // options IE in the PDU SESSION ESTABLISHMENT REQUEST  Extended protocol
  // configuration options: See subclause 10.5.6.3A in 3GPP TS 24.008.

  protocol_configuration_options_t pco_req = {};
  smreq->req.get_epco(pco_req);
  protocol_configuration_options_t pco_resp    = {};
  protocol_configuration_options_ids_t pco_ids = {
      .pi_ipcp                                     = 0,
      .ci_dns_server_ipv4_address_request          = 0,
      .ci_ip_address_allocation_via_nas_signalling = 0,
      .ci_ipv4_address_allocation_via_dhcpv4       = 0,
      .ci_ipv4_link_mtu_request                    = 0,
      .ci_dns_server_ipv6_address_request          = 0,
      .ci_ipv6_p_cscf_request                      = 0,
      .ci_ipv4_p_cscf_request                      = 0,
      .ci_selected_bearer_control_mode             = 0};

  smf_app_inst->process_pco_request(pco_req, dnn, pco_resp, pco_ids);
  sm_context_resp_pending->res.set_epco(pco_resp);

  // Address allocation based on PDN type, IP Address pool is controlled
  // by SMF
  bool set_paa = false;
  paa_t paa    = {};
  Logger::smf_app().debug("UE Address Allocation");
  bool paa_static_ip = false;

  std::shared_ptr<session_management_subscription> ss = {};
  std::shared_ptr<dnn_configuration_t> sdc            = {};
  find_dnn_subscription(snssai, ss);
  if (nullptr != ss) ss->find_dnn_configuration(dnn, sdc);
  // Selected PDU session type: the requested one, narrowed to IPv4 when the
  // DNN or the subscription allows IPv4 only (TS 23.501 5.8.2.2.1)
  if ((sp->pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_IPV4V6) &&
      is_ipv4_only(dnn, sdc)) {
    sp->pdu_session_type.pdu_session_type = PDU_SESSION_TYPE_E_IPV4;
  }
  paa.pdu_session_type = sp->pdu_session_type;
  if (nullptr != ss) {
    if (nullptr != sdc) {
      // Static IP address allocation
      for (auto addr : sdc->static_ip_addresses) {
        if ((sp->pdu_session_type.pdu_session_type ==
             PDU_SESSION_TYPE_E_IPV4V6) or
            (sp->pdu_session_type.pdu_session_type ==
             PDU_SESSION_TYPE_E_IPV4)) {
          if (addr.ip_address_type == IP_ADDRESS_TYPE_IPV4_ADDRESS) {
            Logger::smf_app().debug(
                "Static IP Address with IPv4 %s",
                inet_ntoa(*((struct in_addr*) &addr.u1.ipv4_address)));
            paa.ipv4_address.s_addr = addr.u1.ipv4_address.s_addr;
            paa.pdu_session_type = pdu_session_type_e::PDU_SESSION_TYPE_E_IPV4;
            // No IPv6 prefix comes with a static IPv4 address: the session
            // is IPv4
            sp->pdu_session_type.pdu_session_type = PDU_SESSION_TYPE_E_IPV4;
            set_paa                               = true;
            paa_static_ip                         = true;
          }
        } else if (
            sp->pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_IPV6) {
          paa.pdu_session_type = pdu_session_type_e::PDU_SESSION_TYPE_E_IPV6;
          if (addr.ip_address_type == IP_ADDRESS_TYPE_IPV6_ADDRESS) {
            paa.ipv6_address = addr.u1.ipv6_address;
          } else if (addr.ip_address_type == IP_ADDRESS_TYPE_IPV6_PREFIX) {
            paa.ipv6_address = addr.u1.ipv6_prefix.prefix;
            // TODO: prefix length
          }
          char str_addr6[INET6_ADDRSTRLEN];
          if (inet_ntop(
                  AF_INET6, &paa.ipv6_address, str_addr6, sizeof(str_addr6))) {
            Logger::smf_app().debug(
                "Static IP Address with IPv6 %s", str_addr6);
          }
          set_paa       = true;
          paa_static_ip = true;
        }
      }

      // IPv4 Framed Route
      for (auto ipv4_frame_route : sdc->ipv4_frame_routes) {
        pfcp::framed_route_s framed_route;
        framed_route.framed_route = ipv4_frame_route;
        sp->add_ipv4_frame_route(framed_route);
      }
    }
  }

  switch (sp->pdu_session_type.pdu_session_type) {
    case PDU_SESSION_TYPE_E_IPV4V6: {
      Logger::smf_app().debug(
          "PDU Session Type IPv4v6, select PDU Session Type IPv4");
      // TODO: use requested PDU Session Type?
      //     paa.pdu_session_type.pdu_session_type = PDU_SESSION_TYPE_E_IPV4V6;
      if ((not paa_static_ip) || (not paa.is_ip_assigned())) {
        bool success = paa_dynamic::get_instance().get_free_paa(dnn, paa);
        if (success) {
          set_paa = true;
        } else {
          // ALL_DYNAMIC_ADDRESSES_ARE_OCCUPIED;
          send_pdu_session_establishment_response_reject(
              smreq, k5gsmCauseInsufficientResources,
              pdu_session_application_error_e::
                  PDU_SESSION_APPLICATION_ERROR_INSUFFICIENT_RESOURCES_SLICE_DNN,
              http_status_code::INTERNAL_SERVER_ERROR);
          return;
        }
      } else if ((paa_static_ip) && (paa.is_ip_assigned())) {
        set_paa = true;
      }
      Logger::smf_app().info(
          "PAA, Ipv4 Address: %s",
          inet_ntoa(*((struct in_addr*) &paa.ipv4_address)));

      char str_addr6[INET6_ADDRSTRLEN];
      if (inet_ntop(
              AF_INET6, &paa.ipv6_address, str_addr6, sizeof(str_addr6))) {
        Logger::smf_app().info("PAA, IPv6 Address: %s", str_addr6);
      }

    }; break;
    case PDU_SESSION_TYPE_E_IPV4: {
      Logger::smf_app().debug("PDU Session Type IPv4");
      if (!pco_ids.ci_ipv4_address_allocation_via_dhcpv4) {
        // use SM NAS signalling
        if ((not paa_static_ip) || (not paa.is_ip_assigned())) {
          bool success = paa_dynamic::get_instance().get_free_paa(dnn, paa);
          if (success) {
            set_paa = true;
          } else {
            send_pdu_session_establishment_response_reject(
                smreq, k5gsmCauseInsufficientResources,
                pdu_session_application_error_e::
                    PDU_SESSION_APPLICATION_ERROR_INSUFFICIENT_RESOURCES_SLICE_DNN,
                http_status_code::INTERNAL_SERVER_ERROR);
            return;
          }

        } else if ((paa_static_ip) && (paa.is_ip_assigned())) {
          set_paa = true;
        }
        Logger::smf_app().info(
            "PAA, Ipv4 Address: %s",
            inet_ntoa(*((struct in_addr*) &paa.ipv4_address)));
      } else {  // use DHCP
        Logger::smf_app().info(
            "UE requests to use DHCPv4 for IPv4 address assignment, this "
            "feature has not been supported yet!");
        // TODO maybe find a better response code
        send_pdu_session_establishment_response_reject(
            smreq, k5gsmCauseUnknownPduSessionType,
            pdu_session_application_error_e::
                PDU_SESSION_APPLICATION_ERROR_PDUTYPE_NOT_SUPPORTED,
            http_status_code::FORBIDDEN);
        return;
        // TODO
      }

    } break;

    case PDU_SESSION_TYPE_E_IPV6: {
      // TODO:
      Logger::smf_app().warn("IPv6 is not supported yet!");
      // PDU Session Establishment Reject
      send_pdu_session_establishment_response_reject(
          smreq, k5gsmCauseUnknownPduSessionType,
          pdu_session_application_error_e::
              PDU_SESSION_APPLICATION_ERROR_PDUTYPE_NOT_SUPPORTED,
          http_status_code::FORBIDDEN);
      return;
    } break;

    case PDU_SESSION_TYPE_E_ETHERNET: {
      Logger::smf_app().info("PDU Session Type Ethernet");
    } break;

    default: {
      Logger::smf_app().error(
          "Unknown PDN type %d", sp->pdu_session_type.pdu_session_type);
      // PDU Session Establishment Reject
      send_pdu_session_establishment_response_reject(
          smreq, k5gsmCauseUnknownPduSessionType,
          pdu_session_application_error_e::
              PDU_SESSION_APPLICATION_ERROR_PDUTYPE_NOT_SUPPORTED,
          http_status_code::FORBIDDEN);
      // sm_context_resp_pending->res.set_cause(k5gsmCauseUnknownPduSessionType);
      return;
    }
  }

  // Store AMF callback URI and subscribe to the status notification: AMF will
  // be notified when SM context changes
  std::string amf_status_uri = smreq->req.get_sm_context_status_uri();
  sp->set_amf_status_uri(amf_status_uri);

  // Get and Store AMF Addr if available
  std::string amf_addr_str = get_amf_addr_from_amf_status_uri(amf_status_uri);
  sp->set_amf_addr(amf_addr_str);

  // Create SM Policy Association with PCF or local PCC rules
  // According to 3GPP TS 23.502 (Section 4.3.2.2.1), The purpose of this step
  // is to receive PCC rules before selecting UPF, If PCC rules are not needed
  // as input for UPF selection, this step can be performed after step 8 (UPF
  // selection, UE IP address allocation)

  std::string sm_context_ref = std::to_string(smreq->scid);
  sp->policy_ptr             = std::make_shared<n7::policy_association>();
  bool use_pcf_policy        = false;
  bool include_ue_ip_in_sm_association_estab = false;
  // Set UE IP address if available
  std::optional<paa_t> paa_opt = std::nullopt;
  if (set_paa) {
    paa_opt                               = std::make_optional<paa_t>(paa);
    include_ue_ip_in_sm_association_estab = true;
  }
  subscribed_default_qos_t default_qos = {};
  get_default_qos(snssai, smreq->req.get_dnn(), default_qos);
  session_ambr_t session_ambr = {};
  get_session_ambr(session_ambr, snssai, smreq->req.get_dnn());

  sp->policy_ptr->set_context(
      smreq->req.get_supi(), smreq->req.get_dnn(), snssai, plmn,
      smreq->req.get_pdu_session_id(), sp->pdu_session_type, default_qos,
      session_ambr, paa_opt);

  sp->policy_ptr->id = smreq->scid;
  // [Policy Control] The SMF shall set the notification URI for the PCF to use
  // to notify the SMF of policy decisions. The SMF shall set the notification
  // The URI value will have the base uri of the SMF

  std::string fmr_format_str = {};
  oai::smf::api::smf_sbi_helper::get_fmt_format_form(
      oai::smf::api::smf_sbi_helper::SmfCallbackPathSmPolicyAssociation,
      fmr_format_str);
  std::string notification_uri =
      smf_cfg->get_nf(oai::config::SMF_CONFIG_NAME)->get_sbi().get_url() +
      oai::smf::api::smf_sbi_helper::SmfCallbackBase() + "/" +
      fmt::format(fmr_format_str, std::to_string(sp->policy_ptr->id).c_str());
  // Add association id to url
  Logger::smf_app().debug(fmt::format(
      "Set the notification URI {} for the PCF to use to notify the SMF of ",
      notification_uri.c_str()));
  sp->policy_ptr->context.setNotificationUri(notification_uri.c_str());

  // NOTE: The decision in association (sp->policy_ptr) is updated from the
  // response from PCF
  n7::sm_policy_status_code status =
      n7::smf_n7::get_instance().create_sm_policy_association(*sp->policy_ptr);
  if (status != n7::sm_policy_status_code::CREATED) {
    Logger::smf_n7().info(
        "PCF SM Policy Association Creation was not successful. Continue "
        "using default rules");
    use_pcf_policy = false;
    sp->policy_ptr.reset();
    // Here, the standard says that we could reject the PDU session or allow
    // the PDU session applying local policies 29.512 Chapter 4.2.2.2
    // TODO I propose to have this behavior configurable, for now we
    // continue
  } else {
    use_pcf_policy = true;
  }
  // TODO use the PCC rules also for QoS and other policy information

  // SMF-initiated SM Policy Modification (with PCF) to report UE
  // IP address change (allocated)
  // Note from 3GPP TS 23.502 (Section 4.3.2.2.1):
  // If an IP address/prefix has been allocated before step 7 (e.g. subscribed
  // static IP address/prefix in UDM/UDR) or the step 7 is performed after step
  // 8, the IP address/prefix can be provided to PCF in step 7 and the IP
  // address/prefix notification in this step can be skipped.

  if (!include_ue_ip_in_sm_association_estab) {
    bool is_sm_policy_modification = false;
    oai::_3gpp::model::SmPolicyUpdateContextData sm_policy_update_context_data =
        {};
    // Set allocated UE IP addr
    switch (sp->pdu_session_type.pdu_session_type) {
      case PDU_SESSION_TYPE_E_IPV4V6: {
        Logger::smf_app().debug("PDU Session Type IPv4v6");
        std::string ue_ipv4_addr_str =
            std::string(inet_ntoa(*((struct in_addr*) &paa.ipv4_address)));
        Logger::smf_app().info("Allocated UE IPv4 Addr: %s", ue_ipv4_addr_str);
        sm_policy_update_context_data.setIpv4Address(ue_ipv4_addr_str);

        char str_addr6[INET6_ADDRSTRLEN];
        if (inet_ntop(
                AF_INET6, &paa.ipv6_address, str_addr6, sizeof(str_addr6))) {
          Logger::smf_app().info("Allocated UE IPv6 prefix: %s", str_addr6);
          std::string ue_ipv6_prefix_str            = std::string(str_addr6);
          oai::_3gpp::model::Ipv6Prefix ipv6_prefix = {};
          ipv6_prefix.setIpv6Prefix(ue_ipv6_prefix_str);
          sm_policy_update_context_data.setIpv6AddressPrefix(ipv6_prefix);
        }
        is_sm_policy_modification = true;

      }; break;
      case PDU_SESSION_TYPE_E_IPV4: {
        Logger::smf_app().debug("PDU Session Type IPv4");
        std::string ue_ipv4_addr_str =
            std::string(inet_ntoa(*((struct in_addr*) &paa.ipv4_address)));
        Logger::smf_app().info("Allocated UE IPv4 Addr: %s", ue_ipv4_addr_str);
        sm_policy_update_context_data.setIpv4Address(ue_ipv4_addr_str);
        is_sm_policy_modification = true;
      } break;

      case PDU_SESSION_TYPE_E_IPV6: {
        // TODO:
        Logger::smf_app().warn("IPv6 is not supported yet!");
      } break;

      default: {
        Logger::smf_app().error(
            "Unknown PDN type %d", sp->pdu_session_type.pdu_session_type);
      }
    }

    // Use Npcf_SMPolicyControl_Update request to trigger SMF initiated SM
    // Policy Association Modification and update SM Policy Association
    if (is_sm_policy_modification and use_pcf_policy) {
      // Work on a copy claimed under the session lock. A colliding
      // INITIAL_REQUEST for this session runs remove_pdu_session() on another
      // SBI worker, which terminates the association and leaves policy_ptr
      // null, and the window from create_sm_policy_association() to here spans
      // the UE IP address allocation.
      std::shared_ptr<n7::policy_association> association = {};
      {
        std::shared_lock lock(sp->m_pdu_session_mutex);
        association = sp->policy_ptr;
      }
      if (!association) {
        Logger::smf_n7().info(
            "SM Policy Association was terminated while the PDU Session was "
            "being created, skipping the Modification");
      } else {
        status = n7::smf_n7::get_instance().update_sm_policy_association(
            sm_policy_update_context_data, association);
        if (status != n7::sm_policy_status_code::OK) {
          Logger::smf_n7().info(
              "SM Policy Association Modification was not successful");
        }
      }
    }
  }

  // Create session establishment procedure and run the procedure
  // if request is accepted
  if (set_paa) {
    sm_context_resp_pending->res.set_paa(paa);
    sp->set(paa);
  }

  // Trigger SMF APP to send response to SMF-HTTP-API-SERVER (Step
  // 5, 4.3.2.2.1 TS 23.502)
  Logger::smf_app().debug(
      "Send ITTI msg to SMF APP to trigger the response of Server");

  pdu_session_create_sm_context_response sm_context_response = {};
  // headers: Location: contains the URI of the newly created resource,
  // according to the structure:
  // {apiRoot}/nsmf-pdusession/{apiVersion}/sm-contexts/{smContextRef}

  auto smf_sbi = smf_cfg->get_nf(oai::config::SMF_CONFIG_NAME)->get_sbi();
  oai::smf::api::smf_sbi_helper::get_fmt_format_form(
      oai::smf::api::smf_sbi_helper::SmfPduSessionPathSmContextsCreate,
      fmr_format_str);
  std::string smf_context_uri =
      smf_sbi.get_url(smf_cfg->enable_tls()) +
      oai::smf::api::smf_sbi_helper::SmfPduSessionBase() +
      fmt::format(fmr_format_str, sm_context_ref);

  sm_context_response.set_smf_context_uri(smf_context_uri);
  sm_context_response.set_cause(k5gsmCauseRequestAccepted);  // TODO

  nlohmann::json json_data          = {};
  json_data["smfServiceInstanceId"] = smf_app_inst->get_smf_instance_id();
  sm_context_response.set_json_data(json_data);
  sm_context_response.set_http_code(http_status_code::CREATED);

  smf_app_inst->trigger_session_create_sm_context_response(
      sm_context_response, smreq->pid);

  // TODO: PDU Session authentication/authorization (Optional)
  // see section 4.3.2.3@3GPP TS 23.502 and section 6.3.1@3GPP TS 24.501

  Logger::smf_app().info("Create a procedure to process this message.");
  auto proc = std::make_shared<session_create_sm_context_procedure>(sp);
  std::shared_ptr<smf_procedure> sproc = proc;

  insert_procedure(sproc);
  if (proc->run(smreq, sm_context_resp_pending, shared_from_this()) ==
      smf_procedure_code::ERROR) {
    // error !
    Logger::smf_app().info(
        "PDU Session Establishment Request: Create SM Context Request "
        "procedure failed");
    remove_procedure(sproc.get());
    // Set cause to error to trigger PDU session establishment reject (step
    // 10)
    sm_context_resp_pending->res.set_cause(
        PDU_SESSION_APPLICATION_ERROR_PEER_NOT_RESPONDING);
  }

  // Step 10. if error when establishing the pdu session,
  // send ITTI message to APP to trigger N1N2MessageTransfer towards AMFs (PDU
  // Session Establishment Reject)
  if (sm_context_resp_pending->res.get_cause() != k5gsmCauseRequestAccepted) {
    // clear pco, ambr

    // free paa
    paa_t free_paa = {};
    free_paa       = sm_context_resp_pending->res.get_paa();
    if (free_paa.is_ip_assigned()) {
      switch (sp->pdu_session_type.pdu_session_type) {
        case PDU_SESSION_TYPE_E_IPV4:
        case PDU_SESSION_TYPE_E_IPV4V6:
        case PDU_SESSION_TYPE_E_IPV6:
          if (!paa_dynamic::get_instance().release_paa(dnn, free_paa)) {
            Logger::smf_app().warn(
                "Could not return the UE IP address of the rejected session "
                "to the pool (DNN %s)",
                dnn.c_str());
          }
          // The session object stays in the context: forget the address, or
          // releasing it later (e.g. on a colliding INITIAL_REQUEST) returns
          // it to the pool again, possibly while another UE holds it
          sp->ipv4 = false;
          sp->ipv6 = false;
          break;
        case PDU_SESSION_TYPE_E_UNSTRUCTURED:
        case PDU_SESSION_TYPE_E_ETHERNET:
        case PDU_SESSION_TYPE_E_RESERVED:
        default:;
      }
    }
    // clear the created context??
    // TODO:

    // Create PDU Session Establishment Reject and embedded in
    // Namf_Communication_N1N2MessageTransfer Request
    Logger::smf_app().debug("Create PDU Session Establishment Reject");
    uint8_t cause_n1 = sm_context_resp_pending->res.get_cause();

    smf_n1::get_instance().create_n1_pdu_session_establishment_reject(
        sm_context_resp_pending->res, n1_sm_message, cause_n1);
    conv::convert_string_2_hex(n1_sm_message, n1_sm_msg_hex);
    sm_context_resp_pending->res.set_n1_sm_message(n1_sm_msg_hex);

    // Get SUPI and put into URL
    std::string supi = sm_context_resp_pending->res.get_supi();
    // TODO: use sbi_helper
    std::string api_version = smf_cfg->get_nf(oai::config::AMF_CONFIG_NAME)
                                  ->get_sbi()
                                  .get_api_version();
    std::string url = sp->get_amf_addr() +
                      oai::smf::api::smf_sbi_helper::
                          get_amf_comm_ue_context_n1_n2_message_base_uri(supi);
    sm_context_resp_pending->res.set_amf_url(url);

    // Fill the json part
    nlohmann::json json_data = {};
    json_data["n1MessageContainer"]["n1MessageClass"] =
        oai::utils::N1N2_MESSAGE_CLASS;
    json_data["n1MessageContainer"]["n1MessageContent"]["contentId"] =
        oai::utils::N1_SM_CONTENT_ID;
    json_data["pduSessionId"] =
        sm_context_resp_pending->res.get_pdu_session_id();
    sm_context_resp_pending->res.set_json_data(json_data);

    // Send ITTI message to N11 to trigger N1N2MessageTransfer towards AMFs
    Logger::smf_app().info(
        "Sending ITTI message %s to task TASK_SMF_SBI",
        sm_context_resp_pending->get_msg_name());
    int ret = itti_inst->send_msg(sm_context_resp_pending);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_SBI",
          sm_context_resp_pending->get_msg_name());
    }

    // unsubscribes to the modifications of Session Management Subscription data
    // for the corresponding (SUPI, DNN, S-NSSAI of the HPLMN)
    std::string key                             = {};
    oai::_3gpp::model::Snssai snssai_3gpp_model = {};
    xgpp_conv::snssai_to_model(snssai, snssai_3gpp_model);

    smf_app_inst->get_dnn_snssai_key(dnn, snssai_3gpp_model, key);
    std::shared_ptr<oai::_3gpp::model::SdmSubscription> sdm_subscription = {};
    get_sdm_subscription(key, sdm_subscription);
    if (sdm_subscription) unsubscribe_sdm_subscriptions(supi, sdm_subscription);
  }
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_modification_request(
    std::shared_ptr<Nas5gsmMessage>& nas_message,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  Logger::smf_app().debug("PDU_SESSION_MODIFICATION_REQUEST");

  sm_context_resp.get()->session_procedure_type =
      session_management_procedures_type_e::
          PDU_SESSION_MODIFICATION_UE_INITIATED_STEP1;

  // check if the PDU Session Release Command is already sent for this
  // message (see section 6.3.3.5 @3GPP TS 24.501)
  if (sp.get()->get_pdu_session_status() ==
      pdu_session_status_t::InactivePending) {
    // Ignore the message
    Logger::smf_app().info(
        "A PDU Session Release Command has been sent for this session "
        "(session ID %d), ignore the message!",
        nas_message->GetHeader().GetPduSessionIdentity());
    return false;
  }

  // check if the session is in state Modification pending, SMF will
  // ignore this message (see section 6.3.2.5 @3GPP TS 24.501)
  if (sp.get()->get_pdu_session_status() ==
      pdu_session_status_t::ModificationPending) {
    // Ignore the message
    Logger::smf_app().info(
        "This PDU session is in MODIFICATION_PENDING State (session ID "
        "%d), ignore the message!",
        nas_message->GetHeader().GetPduSessionIdentity());
    return false;
  }

  // See section 6.4.2 - UE-requested PDU Session modification procedure@
  // 3GPP TS 24.501  Verify PDU Session Identity
  if (sm_context_request.get()->req.get_pdu_session_id() !=
      nas_message->GetHeader().GetPduSessionIdentity()) {
    // TODO: PDU Session ID mismatch
  }

  // The SMF cannot create a QoS flow requested by the UE (no PCF request for
  // UE-initiated resource modification, no N4 update), so reject a request
  // to create a QoS rule (TS 24.501 6.4.2.4.3, cause #37)
  std::optional<oai::nas::QosRules> requested_qos_rules = std::nullopt;
  std::dynamic_pointer_cast<oai::nas::PduSessionModificationRequest>(
      nas_message)
      ->GetRequestedQosRules(requested_qos_rules);
  std::vector<oai::nas::QosRule> requested_rules = {};
  if (requested_qos_rules.has_value())
    requested_qos_rules.value().Get(requested_rules);
  if (std::any_of(
          requested_rules.begin(), requested_rules.end(), [](const auto& r) {
            return r.GetRuleOperationCode() ==
                   oai::nas::kQosRuleRuleOperationCodeCreateNewQosRule;
          })) {
    Logger::smf_app().warn(
        "UE requested a new QoS rule, which is not supported, send PDU "
        "Session Modification Reject");
    std::string n1_sm_msg = {}, n1_sm_msg_hex = {};
    if (smf_n1::get_instance().create_n1_pdu_session_modification_reject(
            nas_message->GetHeader().GetPduSessionIdentity(),
            nas_message->GetHeader().GetProcedureTransactionIdentity(),
            n1_sm_msg, k5gsmCause5gsQosNotAccepted)) {
      conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
      smf_app_inst->trigger_update_context_error_response(
          http_status_code::FORBIDDEN,
          PDU_SESSION_APPLICATION_ERROR_N1_SM_ERROR, n1_sm_msg_hex,
          sm_context_request.get()->pid);
    } else {
      smf_app_inst->trigger_http_response(
          http_status_code::INTERNAL_SERVER_ERROR,
          sm_context_request.get()->pid,
          N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE);
    }
    return false;
  }

  // PTI
  Logger::smf_app().info(
      "PTI %d", nas_message->GetHeader().GetProcedureTransactionIdentity());
  procedure_transaction_id_t pti = {
      .procedure_transaction_id =
          nas_message->GetHeader().GetProcedureTransactionIdentity()};
  sm_context_resp.get()->res.set_pti(pti);

  // Message Type
  // TODO: _5GSMCapability
  // TODO: Cause
  // TODO: maximum_number_of_supported_packet_filters
  // TODO: AlwaysonPDUSessionRequested
  // TODO: IntergrityProtectionMaximumDataRate

  // Process QoS rules and Qos Flow descriptions
  update_qos_info(sp, sm_context_resp.get()->res, nas_message);

  // TODO: MappedEPSBearerContexts
  // TODO: ExtendedProtocolConfigurationOptions

  // section 6.3.2. Network-requested PDU Session modification procedure @
  // 3GPP TS 24.501  requested QoS rules (including packet filters) and/or
  // requested QoS flow descriptions  session-AMBR, session TMBR
  // PTI or UE capability

  // Create a N1 SM (PDU Session Modification Command) and N2 SM (PDU
  // Session Resource Modify Request Transfer IE)
  std::string n1_sm_msg_to_be_created, n1_sm_msg_hex_to_be_created;
  std::string n2_sm_info_to_be_created, n2_sm_info_hex_to_be_created;
  // N1 SM (PDU Session Modification Command)
  if (not smf_n1::get_instance().create_n1_pdu_session_modification_command(
          sm_context_resp.get()->res, n1_sm_msg_to_be_created,
          k5gsmCauseUnknown) or
      // N2 SM (PDU Session Resource Modify Request Transfer IE)
      not smf_n2::get_instance()
              .create_n2_pdu_session_resource_modify_request_transfer(
                  sm_context_resp.get()->res,
                  n2_sm_info_type_e::PDU_RES_MOD_REQ,
                  n2_sm_info_to_be_created)) {
    smf_app_inst->trigger_http_response(
        http_status_code::INTERNAL_SERVER_ERROR, sm_context_request.get()->pid,
        N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE);

    return false;
  }

  conv::convert_string_2_hex(
      n1_sm_msg_to_be_created, n1_sm_msg_hex_to_be_created);
  conv::convert_string_2_hex(
      n2_sm_info_to_be_created, n2_sm_info_hex_to_be_created);

  sm_context_resp.get()->res.set_n1_sm_message(n1_sm_msg_hex_to_be_created);
  sm_context_resp.get()->res.set_n2_sm_information(
      n2_sm_info_hex_to_be_created);
  sm_context_resp.get()->res.set_n2_sm_info_type("PDU_RES_MOD_REQ");

  // Fill the json part with SmContextUpdatedData
  nlohmann::json json_data           = {};
  json_data["n1SmMsg"]["contentId"]  = oai::utils::N1_SM_CONTENT_ID;
  json_data["n2SmInfo"]["contentId"] = N2_SM_CONTENT_ID;
  json_data["n2SmInfoType"]          = "PDU_RES_MOD_REQ";  // NGAP message

  sm_context_resp.get()->res.set_json_data(json_data);
  // Update PDU Session status
  sp.get()->set_pdu_session_status(pdu_session_status_t::ModificationPending);

  scid_t scid = {};
  try {
    scid = std::stoi(sm_context_request.get()->scid);
  } catch (const std::exception& err) {
    Logger::smf_app().warn(
        "Couldn't retrieve "
        "the corresponding SMF context, ignore message!");
    return false;
  }

  // Store the context for the timer handling
  sp.get()->set_pending_n11_msg(
      std::dynamic_pointer_cast<itti_sbi_msg>(sm_context_resp));
  // A new procedure gets its own four retransmissions
  sp.get()->set_number_retransmission_T3591(0);
  // start timer T3591
  // get smf_pdu_session and set the corresponding timer
  sp.get()->timer_T3591 = itti_inst->timer_setup(
      T3591_TIMER_VALUE_SEC, 0, TASK_SMF_APP, TASK_SMF_APP_TRIGGER_T3591, scid);

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_modification_complete(
    std::shared_ptr<Nas5gsmMessage>& nas_message,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  /* see section 6.3.2.3@3GPP TS 24.501 V16.1.0
   Upon receipt of a PDU SESSION MODIFICATION COMPLETE message, the SMF
   shall stop timer T3591 and shall consider the PDU session as modified.
   If the selected SSC mode of the PDU session is "SSC mode 3" and the PDU
   SESSION MODIFICATION COMMAND message included 5GSM cause #39
   "reactivation requested", the SMF shall start timer T3593. If the PDU
   Session Address Lifetime value is sent to the UE in the PDU SESSION
   MODIFICATION COMMAND message then timer T3593 shall be started with the
   same value, otherwise it shall use a default value.
   */
  // Update PDU Session status -> ACTIVE
  sp.get()->set_pdu_session_status(pdu_session_status_t::Active);
  // stop T3591
  itti_inst->timer_remove(sp.get()->timer_T3591);

  sm_context_resp.get()->session_procedure_type =
      session_management_procedures_type_e::
          PDU_SESSION_MODIFICATION_UE_INITIATED_STEP3;
  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_modification_command_reject(
    std::shared_ptr<Nas5gsmMessage>& nas_message,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  sm_context_resp.get()->session_procedure_type =
      session_management_procedures_type_e::
          PDU_SESSION_MODIFICATION_UE_INITIATED_STEP3;

  // Verify PDU Session Identity
  if (sm_context_request.get()->req.get_pdu_session_id() !=
      nas_message->GetHeader().GetPduSessionIdentity()) {
    // TODO: PDU Session ID mismatch
  }

  Logger::smf_app().info(
      "PTI %d", nas_message->GetHeader().GetProcedureTransactionIdentity());
  procedure_transaction_id_t pti = {
      .procedure_transaction_id =
          nas_message->GetHeader().GetProcedureTransactionIdentity()};
  sm_context_resp.get()->res.set_pti(pti);

  // Message Type
  uint8_t message_type = nas_message->GetHeader().GetMessageType();
  if (message_type != kPduSessionModificationCommandReject) {
    return false;
  }

  //_5GSMCause
  oai::nas::_5gsmCause _5gsm_cause = {};
  (std::dynamic_pointer_cast<oai::nas::PduSessionModificationCommandReject>(
       nas_message))
      ->Get5gsmCause(_5gsm_cause);
  if (_5gsm_cause.GetValue() == k5gsmCauseInvalidPduSessionIdentity) {
    // Update PDU Session status -> INACTIVE
    sp.get()->set_pdu_session_status(pdu_session_status_t::Inactive);
    // TODO: Release locally the existing PDU Session (see
    // section 6.3.2.5@3GPP TS 24.501)
  } else if (
      sp.get()->get_pdu_session_status() ==
      pdu_session_status_t::ModificationPending) {
    // Update PDU Session status -> ACTIVE
    sp.get()->set_pdu_session_status(pdu_session_status_t::Active);
  }

  // presence
  // ExtendedProtocolConfigurationOptions

  // stop T3591
  itti_inst->timer_remove(sp.get()->timer_T3591);

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_release_request(
    std::shared_ptr<Nas5gsmMessage>& nas_message,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  std::string n1_sm_msg, n1_sm_msg_hex;
  std::string n2_sm_info, n2_sm_info_hex;

  sm_context_resp.get()->session_procedure_type =
      session_management_procedures_type_e::
          PDU_SESSION_RELEASE_UE_REQUESTED_STEP1;

  // verify PDU Session ID
  if (sm_context_request.get()->req.get_pdu_session_id() !=
      nas_message->GetHeader().GetPduSessionIdentity()) {
    // TODO: PDU Session ID mismatch
  }

  // Abnormal cases in network side (see section 6.4.3.6 @3GPP TS 24.501)
  if (sp.get()->get_pdu_session_status() == pdu_session_status_t::Inactive) {
    Logger::smf_app().warn(
        "PDU Session status: INACTIVE, send PDU Session Release Reject "
        "to UE!");
    if (smf_n1::get_instance().create_n1_pdu_session_release_reject(
            sm_context_request.get()->req, n1_sm_msg,
            k5gsmCauseInvalidPduSessionIdentity)) {
      conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
      // trigger to send reply to AMF
      smf_app_inst->trigger_update_context_error_response(
          http_status_code::FORBIDDEN,
          PDU_SESSION_APPLICATION_ERROR_NETWORK_FAILURE, n1_sm_msg_hex,
          sm_context_request.get()->pid);
    } else {
      smf_app_inst->trigger_http_response(
          http_status_code::INTERNAL_SERVER_ERROR,
          sm_context_request.get()->pid,
          N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE);
    }
    return false;
  }
  // Abnormal cases in network side (see section 6.3.3.5 @3GPP TS 24.501)
  if (sp.get()->get_pdu_session_status() ==
      pdu_session_status_t::InactivePending) {
    // Ignore the message
    Logger::smf_app().info(
        "A PDU Session Release Command has been sent for this session "
        "(session ID %d), ignore the message!",
        nas_message->GetHeader().GetPduSessionIdentity());
    return false;
  }

  procedure_transaction_id_t pti = {
      .procedure_transaction_id =
          nas_message->GetHeader().GetProcedureTransactionIdentity()};

  Logger::smf_app().info("PTI %d", pti.procedure_transaction_id);
  sm_context_resp.get()->res.set_pti(pti);

  // Message Type
  // Presence
  // 5GSM Cause
  // Extended Protocol Configuration Options

  // Release the resources related to this PDU Session (in Procedure)

  // get the associated QoS flows: to be used for PFCP Session
  // Modification procedure
  //  std::vector<smf_qos_flow> qos_flows;
  //  sp.get()->get_qos_flows(qos_flows);
  //  for (auto i : qos_flows) {
  //    sm_context_request.get()->req.add_qfi(i.qfi.qfi);
  //  }
  std::vector<pfcp::qfi_t> qfis = sp->get_session_handler()->get_all_qfis();
  for (const auto& qfi : qfis) {
    sm_context_request->req.add_qfi(qfi.qfi);
  }

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_release_complete(
    std::shared_ptr<Nas5gsmMessage>& nas_message,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  sm_context_resp.get()->session_procedure_type =
      session_management_procedures_type_e::
          PDU_SESSION_RELEASE_UE_REQUESTED_STEP3;

  // verify PDU Session ID
  if (sm_context_request.get()->req.get_pdu_session_id() !=
      nas_message->GetHeader().GetPduSessionIdentity()) {
    // TODO: PDU Session ID mismatch
  }

  Logger::smf_app().info(
      "PTI %d", nas_message->GetHeader().GetProcedureTransactionIdentity());
  procedure_transaction_id_t pti = {
      .procedure_transaction_id =
          nas_message->GetHeader().GetProcedureTransactionIdentity()};

  // Message Type
  uint8_t message_type = nas_message->GetHeader().GetMessageType();
  if (message_type != kPduSessionReleaseComplete) {
    // TODO: Message Type mismatch
    // return false;
  }

  // 5GSM Cause
  // Extended Protocol Configuration Options

  // TODO [N11-AMF-UPDATE]: Implement Nsmf_PDUSession_SMContextStatusNotify to
  // AMF N11 SMContextStatusNotify Notify AMF that the SM context for this PDU
  // Session is released
  //   - Populate SmContextStatusNotification with resourceStatus = "RELEASED"
  //   [TS 29.502 §5.6.2.5]
  //   - Retrieve AMF SM context notification URI from session context
  //   [TS 29.502 §5.6.1.2]
  //   - Call smf_sbi::send_sm_context_status_notification() (stub exists at
  //   smf_sbi.cpp:337)
  //   - Handle AMF response (200 OK expected; log on error)
  //   - Clear AMF SM context binding after successful notification
  // Standards: TS 23.502 §4.3.4 step 10, TS 29.502 §5.6.2.5
  scid_t scid = {};
  try {
    scid = std::stoi(sm_context_request.get()->scid);
  } catch (const std::exception& err) {
    Logger::smf_app().warn(
        "Received a PDU Session Update SM Context Request, couldn't "
        "retrieve the corresponding SMF context, ignore message!");
    // TODO: return;
  }

  Logger::smf_app().debug("Signal the SM Context Status Change");
  std::string status = "RELEASED";
  event_sub.sm_context_status(scid, status);

  // TODO [N11-AMF-UPDATE]: Call smf_sbi::send_sm_context_status_notification()
  // here Task 4.8: The function exists at smf_sbi.cpp:337 but is never invoked
  // for PDU session release
  //   Wire it here after triggering the release event [TS 29.502 §5.6.2.5]
  if (sp.get()->get_pdu_session_status() == pdu_session_status_t::Active) {
    Logger::smf_app().debug(
        "Signal the PDU Session Release Event notification");
    trigger_pdu_session_release(scid, 1);
  }

  // SM Policy Association termination
  sp->terminate_policy_association();
  // TODO: SMF un-subscribes from Session Management Subscription data
  // changes notification from UDM by invoking Numd_SDM_Unsubscribe

  // TODO: should check if sd context exist

  if (get_number_pdu_sessions() == 0) {
    Logger::smf_app().debug(
        "Unsubscribe from Session Management Subscription data changes "
        "notification from UDM");
    // TODO: unsubscribes from Session Management Subscription data
    // changes notification from UDM
  }

  // TODO: Invoke Nudm_UECM_Deregistration

  // Update PDU Session status -> INACTIVE
  sp.get()->set_pdu_session_status(pdu_session_status_t::Inactive);
  // Stop timer T3592
  itti_inst->timer_remove(sp.get()->timer_T3592);
  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_resource_setup_response_transfer(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request) {
  std::string n1_sm_msg, n1_sm_msg_hex;

  // PDUSessionResourceSetupResponseTransfer
  std::shared_ptr<oai::ngap::PduSessionResourceSetupResponseTransfer>
      decoded_msg = std::make_shared<
          oai::ngap::PduSessionResourceSetupResponseTransfer>();

  int decode_status = smf_n2::get_instance().decode_n2_sm_information(
      decoded_msg, n2_sm_information);
  if (decode_status == KEncodeDecodeError) {
    // error, send error to AMF
    Logger::smf_app().warn(
        "Decode N2 SM (Ngap_PDUSessionResourceSetupResponseTransfer) "
        "failed!");
    // PDU Session Establishment Reject
    // 24.501: response with a 5GSM STATUS message including cause "#95
    // Semantically incorrect message"
    if (smf_n1::get_instance().create_n1_pdu_session_establishment_reject(
            sm_context_request.get()->req, n1_sm_msg,
            k5gsmCauseSemanticallyIncorrectMessage)) {
      conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
      // trigger to send reply to AMF
      smf_app_inst->trigger_update_context_error_response(
          http_status_code::FORBIDDEN,
          PDU_SESSION_APPLICATION_ERROR_N2_SM_ERROR,
          sm_context_request.get()->pid);

    } else {
      smf_app_inst->trigger_http_response(
          http_status_code::INTERNAL_SERVER_ERROR,
          sm_context_request.get()->pid,
          N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE);
    }
    return false;
  }

  // store AN Tunnel Info + list of accepted QFIs
  pfcp::fteid_t dl_teid                                     = {};
  oai::ngap::QosFlowPerTnlInformation qos_flow_per_tnl_info = {};
  decoded_msg->getDlQosFlowPerTnlInformation(qos_flow_per_tnl_info);

  UpTransportLayerInformation up_transport_layer_information = {};
  oai::ngap::AssociatedQosFlowList associated_qos_flow_list  = {};
  qos_flow_per_tnl_info.get(
      up_transport_layer_information, associated_qos_flow_list);

  TransportLayerAddress transport_layer_address_ul = {};
  GtpTeid gtp_teid_ul                              = {};
  up_transport_layer_information.get(transport_layer_address_ul, gtp_teid_ul);
  std::optional<struct in_addr> ipv4_addr_opt =
      transport_layer_address_ul.getIpv4Address();
  if (ipv4_addr_opt.has_value()) {
    dl_teid.ipv4_address = ipv4_addr_opt.value();
  }
  gtp_teid_ul.get(dl_teid.teid);

  dl_teid.v4 = 1;  // Only V4 for now
  sm_context_request.get()->req.set_dl_fteid(dl_teid);

  Logger::smf_app().debug(
      "DL GTP F-TEID (AN F-TEID) "
      "0x%" PRIx32 " ",
      dl_teid.teid);
  Logger::smf_app().debug(
      "uPTransportLayerInformation (AN IP Addr) %s",
      conv::toString(dl_teid.ipv4_address).c_str());

  std::vector<oai::ngap::AssociatedQosFlowItem> associated_qos_flow_item_list;

  associated_qos_flow_list.get(associated_qos_flow_item_list);
  for (const auto& flow_item : associated_qos_flow_item_list) {
    oai::ngap::QosFlowIdentifier qos_flow_identifier = {};
    flow_item.get(qos_flow_identifier);
    long qfi_value = 0;
    qos_flow_identifier.get(qfi_value);
    pfcp::qfi_t qfi((uint8_t) qfi_value);
    sm_context_request.get()->req.add_qfi(qfi);
    Logger::smf_app().debug(
        "QoSFlowPerTNLInformation, AssociatedQosFlowList, QFI %d", qfi_value);
  }

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_resource_setup_unsuccessful_transfer(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request) {
  std::string n1_sm_msg, n1_sm_msg_hex;

  // Ngap_PDUSessionResourceSetupUnsuccessfulTransfer
  std::shared_ptr<PduSessionResourceSetupUnsuccessfulTransfer> decoded_msg =
      std::make_shared<PduSessionResourceSetupUnsuccessfulTransfer>();
  int decode_status = smf_n2::get_instance().decode_n2_sm_information(
      decoded_msg, n2_sm_information);

  if (decode_status == KEncodeDecodeError) {
    Logger::smf_app().warn(
        "Decode N2 SM (PDUSessionResourceSetupUnsuccessfulTransfer) "
        "failed!");
    // trigger to send reply to AMF
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N2_SM_ERROR,
        sm_context_request.get()->pid);
    return false;
  }

  // PDU Session Establishment Reject, 24.501 cause "#26 Insufficient
  // resources"
  if (smf_n1::get_instance().create_n1_pdu_session_establishment_reject(
          sm_context_request.get()->req, n1_sm_msg,
          k5gsmCauseInsufficientResources)) {
    conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
    // trigger to send reply to AMF
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::FORBIDDEN,
        PDU_SESSION_APPLICATION_ERROR_UE_NOT_RESPONDING, n1_sm_msg_hex,
        sm_context_request.get()->pid);

    // TODO: Need release established resources?
  } else {
    smf_app_inst->trigger_http_response(
        http_status_code::INTERNAL_SERVER_ERROR, sm_context_request.get()->pid,
        N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE);
  }
  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_resource_modify_response_transfer(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request) {
  std::string n1_sm_msg, n1_sm_msg_hex;

  // PDUSessionResourceModifyResponseTransfer
  std::shared_ptr<PduSessionResourceModifyResponseTransfer> decoded_msg =
      std::make_shared<PduSessionResourceModifyResponseTransfer>();
  int decode_status = smf_n2::get_instance().decode_n2_sm_information(
      decoded_msg, n2_sm_information);

  if (decode_status == KEncodeDecodeError) {
    Logger::smf_app().warn(
        "Decode N2 SM (PduSessionResourceModifyResponseTransfer) "
        "failed!");
    // trigger to send reply to AMF
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N2_SM_ERROR,
        sm_context_request.get()->pid);
    return false;
  }

  // see section 8.2.3 (PDU Session Resource Modify) @3GPP TS 38.413
  // if dL_NGU_UP_TNLInformation is included, it shall be considered as
  // the new DL transport layer addr for the PDU session (should be
  // verified)
  // TODO: may include uL_NGU_UP_TNLInformation (mapping between each new
  // DL transport layer address and the corresponding UL transport layer
  // address)
  pfcp::fteid_t dl_teid;

  std::optional<UpTransportLayerInformation> dl_ng_u_up_tnl_information = {};
  decoded_msg->getDlNgUUpTnlInformation(dl_ng_u_up_tnl_information);
  if (dl_ng_u_up_tnl_information.has_value()) {
    TransportLayerAddress transport_layer_address_ul = {};
    GtpTeid gtp_teid_ul                              = {};
    (dl_ng_u_up_tnl_information.value())
        .get(transport_layer_address_ul, gtp_teid_ul);
    std::optional<struct in_addr> ipv4_addr_opt =
        transport_layer_address_ul.getIpv4Address();
    if (ipv4_addr_opt.has_value()) {
      dl_teid.ipv4_address = ipv4_addr_opt.value();
    }
    gtp_teid_ul.get(dl_teid.teid);
    dl_teid.v4 = 1;  // Only v4 for now
    sm_context_request.get()->req.set_dl_fteid(dl_teid);
  }

  // list of Qos Flows which have been successfully setup or modified
  std::optional<QosFlowAddOrModifyResponseList> qos_flow_response_list = {};
  decoded_msg->getQosFlowAddOrModifyRequestList(qos_flow_response_list);
  if (qos_flow_response_list.has_value()) {
    std::vector<QosFlowAddOrModifyResponseItem> qos_response_item_list;
    (qos_flow_response_list.value()).get(qos_response_item_list);
    for (const auto& response_item : qos_response_item_list) {
      QosFlowIdentifier qos_flow_identifier = {};
      response_item.getQosFlowIdentifier(qos_flow_identifier);
      sm_context_request.get()->req.add_qfi(
          (uint8_t) qos_flow_identifier.get());
    }
  }

  // TODO: Additional DL QoS Flow per TNL Information
  // TODO: QoS Flow Failed to Add or Modify List
  // TODO: Additional NG-U UP TNL Information
  // TODO: Redundant DL NG-U UP TNL Information
  // TODO: Redundant UL NG-U UP TNL Information
  // TODO: Additional Redundant DL QoS Flow per TNL Information
  // TODO: Additional Redundant NG-U UP TNL Information
  // TODO: Secondary RAT Usage Information
  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_resource_release_response_transfer(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<smf_pdu_session>& sp) {
  std::string n1_sm_msg, n1_sm_msg_hex;

  // TODO: SMF does nothing (Step 7, section 4.3.4.2@3GPP TS 23.502)
  // PDUSessionResourceReleaseResponseTransfer
  std::shared_ptr<PduSessionResourceReleaseResponseTransfer> decoded_msg =
      std::make_shared<PduSessionResourceReleaseResponseTransfer>();
  int decode_status = smf_n2::get_instance().decode_n2_sm_information(
      decoded_msg, n2_sm_information);
  if (decode_status == KEncodeDecodeError) {
    Logger::smf_app().warn(
        "Decode N2 SM (Ngap_PDUSessionResourceReleaseResponseTransfer) "
        "failed!");
    // trigger to send reply to AMF
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N2_SM_ERROR,
        sm_context_request.get()->pid);

    return false;
  }

  scid_t scid = {};
  try {
    scid = std::stoi(sm_context_request->scid);
  } catch (const std::exception& err) {
    Logger::smf_app().warn(
        "Couldn't retrieve "
        "the corresponding SMF context, ignore message!");
    return false;
  }

  // Notify AMF that the SM context for this PDU session is released
  if (sp.get()->get_pdu_session_status() == pdu_session_status_t::Active) {
    trigger_pdu_session_release(scid, 1);
  }

  smf_app_inst->trigger_http_response(
      http_status_code::OK, sm_context_request.get()->pid,
      N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE);

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_service_request(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  std::string n2_sm_info, n2_sm_info_hex;

  // Update upCnxState
  sp->set_upCnx_state(upCnx_state_e::UPCNX_STATE_ACTIVATING);

  // get QFIs associated with PDU session ID
  //  std::vector<smf_qos_flow> qos_flows = {};
  //  sp.get()->get_qos_flows(qos_flows);
  //  for (auto i : qos_flows) {
  //    sm_context_request.get()->req.add_qfi(i.qfi.qfi);
  //    qos_flow_context_updated qcu = {};
  //    qcu.set_cause(k5gsmCauseRequestAccepted);
  //    qcu.set_qfi(i.qfi);
  //    qcu.set_ul_fteid(i.ul_fteid);
  //    qcu.set_qos_profile(i.qos_profile);
  //    sm_context_resp.get()->res.add_qos_flow_context_updated(qcu);
  //  }
  std::vector<pfcp::qfi_t> qfis = sp->get_session_handler()->get_all_qfis();
  for (const auto& qfi : qfis) {
    sm_context_request->req.add_qfi(qfi.qfi);
    qos_flow_context_updated qcu =
        sp->get_session_handler()->get_qos_flow_context_updated(qfi);
    sm_context_resp->res.add_qos_flow_context_updated(qcu);
  }

  sm_context_resp->session_procedure_type =
      session_management_procedures_type_e::SERVICE_REQUEST_UE_TRIGGERED_STEP1;

  // Create N2 SM Information: PDU Session Resource Setup Request Transfer IE
  // N2 SM Information
  smf_n2::get_instance().create_n2_pdu_session_resource_setup_request_transfer(
      sm_context_resp->res, n2_sm_info_type_e::PDU_RES_SETUP_REQ, n2_sm_info);

  conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
  sm_context_resp->res.set_n2_sm_information(n2_sm_info_hex);

  // fill the content of SmContextUpdatedData
  nlohmann::json json_data = {};

  json_data["n2SmInfo"]["contentId"] = N2_SM_CONTENT_ID;
  json_data["n2SmInfoType"]          = "PDU_RES_SETUP_REQ";  // NGAP message
  json_data["upCnxState"]            = "ACTIVATING";
  sm_context_resp->res.set_json_data(json_data);

  // Update upCnxState to ACTIVATING
  sp->set_upCnx_state(upCnx_state_e::UPCNX_STATE_ACTIVATING);

  // TODO: If new UPF is used, need to send N4 Session Modification
  // Request/Response to new/old UPF

  // Accept the activation of UP connection and continue to using the current
  // UPF
  // TODO: Accept the activation of UP connection and select a new UPF
  // Reject the activation of UP connection
  // SMF fails to find a suitable I-UPF: i) trigger re-establishment of PDU
  // Session;  or ii) keep PDU session but reject the activation of UP
  // connection;  or iii) release PDU session

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_an_release(
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  // Get QFIs associated with PDU session ID
  auto qfus = sp->get_session_handler()->get_qos_flows_context_updated();
  for (const auto& qfu : qfus) {
    sm_context_request->req.add_qfi(qfu.qfi);
    sm_context_resp->res.add_qos_flow_context_updated(qfu);
  }

  sm_context_resp->session_procedure_type =
      session_management_procedures_type_e::PDU_SESSION_RELEASE_AN_INITIATED;

  // Update upCnxState
  sp->set_upCnx_state(upCnx_state_e::UPCNX_STATE_DEACTIVATED);
  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_pdu_session_update_sm_context_request(
    std::shared_ptr<itti_sbi_update_sm_context_request> smreq) {
  if (smreq->session_procedure_type ==
      session_management_procedures_type_e::
          PDU_SESSION_MODIFICATION_PCF_INITIATED) {
    Logger::smf_app().info(
        "Handle a PCF initiated PDU Session Update"
        "(HTTP version %d)",
        smreq->http_version);
  } else {
    Logger::smf_app().info(
        "Handle a PDU Session Update SM Context Request message from an AMF "
        "(HTTP version %d)",
        smreq->http_version);
  }
  pdu_session_update_sm_context_request sm_context_req_msg = smreq->req;
  std::string n1_sm_msg                                    = {};
  std::string n1_sm_msg_hex                                = {};
  std::string n2_sm_info                                   = {};
  std::string n2_sm_info_hex                               = {};
  bool update_upf                                          = false;
  bool pdu_session_release_procedure                       = false;
  std::optional<policy_delta> policy_delta;
  smf_policy_report partial_success_report;
  std::optional<SmPolicyDecision> pending_policy_decision;
  session_management_procedures_type_e procedure_type(
      session_management_procedures_type_e::
          PDU_SESSION_ESTABLISHMENT_UE_REQUESTED);

  // Step 1. get SMF PDU session context. At this stage, pdu_session must be
  // existed
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!find_pdu_session(sm_context_req_msg.get_pdu_session_id(), sp)) {
    // error
    Logger::smf_app().warn("PDU session context does not exist!");
    // trigger to send reply to AMF
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::NOT_FOUND,
        PDU_SESSION_APPLICATION_ERROR_CONTEXT_NOT_FOUND, smreq->pid);
    return false;
  }

  std::string dnn = sp.get()->get_dnn();
  if ((dnn.compare(sm_context_req_msg.get_dnn()) != 0) or
      (!(sp.get()->get_snssai() == sm_context_req_msg.get_snssai()))) {
    // error
    Logger::smf_n1().warn("DNN/SNSSAI doesn't matched with this session!");
    // trigger to send reply to AMF
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::NOT_FOUND,
        PDU_SESSION_APPLICATION_ERROR_CONTEXT_NOT_FOUND, smreq->pid);
    return false;
  }

  // we need to store HttpResponse and session-related information to be used
  // when receiving the response from UPF
  std::shared_ptr<itti_sbi_update_sm_context_response> sm_context_resp_pending =
      std::make_shared<itti_sbi_update_sm_context_response>(
          TASK_SMF_SBI, TASK_SMF_APP, smreq->pid);

  sm_context_resp_pending->res.set_pdu_session_type(
      sp.get()->get_pdu_session_type().pdu_session_type);

  // Assign necessary information for the response
  xgpp_conv::update_sm_context_response_from_ctx_request(
      smreq, sm_context_resp_pending);

  // Step 2.1. Decode N1 (if content is available)
  if (sm_context_req_msg.n1_sm_msg_is_set()) {
    //    nas_message_t decoded_nas_msg = {};

    auto nas_message = std::make_shared<Nas5gsmMessage>();

    // Step 1. Decode NAS and get the necessary information
    int decoded_size = smf_n1::get_instance().decode_n1_sm_container(
        nas_message, smreq->req.get_n1_sm_message());
    // Failed to decode, send reply to AMF with PDU Session Establishment
    // Reject
    if (decoded_size == KEncodeDecodeError) {
      Logger::smf_app().warn("N1 SM container cannot be decoded correctly!");
      smf_app_inst->trigger_update_context_error_response(
          http_status_code::FORBIDDEN,
          PDU_SESSION_APPLICATION_ERROR_N1_SM_ERROR, smreq->pid);
      return false;
    }

    uint8_t message_type = nas_message->GetHeader().GetMessageType();

    switch (message_type) {
      case kPduSessionModificationRequest: {
        // PDU Session Modification procedure (UE-initiated, step 1.a,
        // Section 4.3.3.2@3GPP TS 23.502). UE initiated PDU session
        // modification request (Step 1)

        procedure_type = session_management_procedures_type_e::
            PDU_SESSION_MODIFICATION_UE_INITIATED_STEP1;
        if (!handle_pdu_session_modification_request(
                nas_message, smreq, sm_context_resp_pending, sp)) {
          // TODO
          return false;
        }

        // don't need to create a procedure to update UPF
      } break;

      case kPduSessionModificationComplete: {
        // PDU Session Modification procedure (UE-initiated/Network-requested)
        // (step 3)  PDU Session  Modification Command Complete
        Logger::smf_app().debug("PDU_SESSION_MODIFICATION_COMPLETE");

        procedure_type = session_management_procedures_type_e::
            PDU_SESSION_MODIFICATION_UE_INITIATED_STEP3;
        if (!handle_pdu_session_modification_complete(
                nas_message, smreq, sm_context_resp_pending, sp)) {
          // TODO:
          return false;
        }
        // don't need to create a procedure to update UPF
      } break;

      case kPduSessionModificationCommandReject: {
        // PDU Session Modification procedure (Section 4.3.3.2@3GPP TS 23.502)
        Logger::smf_app().debug("PDU_SESSION_MODIFICATION_COMMAND_REJECT");

        procedure_type = session_management_procedures_type_e::
            PDU_SESSION_MODIFICATION_UE_INITIATED_STEP3;

        if (!handle_pdu_session_modification_command_reject(
                nas_message, smreq, sm_context_resp_pending, sp)) {
          // TODO:
          return false;
        }
        // don't need to create a procedure to update UPF
      } break;

      case kPduSessionReleaseRequest: {
        // PDU Session Release procedure (Section 4.3.4@3GPP TS 23.502)
        // PDU Session Release UE-Initiated (Step 1)

        Logger::smf_app().debug("PDU_SESSION_RELEASE_REQUEST");
        Logger::smf_app().info(
            "PDU Session Release (UE-Initiated), processing N1 SM "
            "Information");
        procedure_type = session_management_procedures_type_e::
            PDU_SESSION_RELEASE_UE_REQUESTED_STEP1;

        if (!handle_pdu_session_release_request(
                nas_message, smreq, sm_context_resp_pending, sp)) {
          // TODO
          return false;
        }
        // need to update UPF accordingly
        update_upf                    = true;
        pdu_session_release_procedure = true;
      } break;

      case kPduSessionReleaseComplete: {
        // PDU Session Release procedure
        // PDU Session Release UE-Initiated (Step 3)

        Logger::smf_app().debug("PDU_SESSION_RELEASE_COMPLETE");
        Logger::smf_app().info(
            "PDU Session Release Complete (UE-Initiated), processing N1 SM "
            "Information");
        procedure_type = session_management_procedures_type_e::
            PDU_SESSION_RELEASE_UE_REQUESTED_STEP3;

        if (!handle_pdu_session_release_complete(
                nas_message, smreq, sm_context_resp_pending, sp)) {
          // TODO:
          return false;
        }

        // clear the resources including addresses allocated to this Session and
        // associated QoS flows
        sp->deallocate_ressources(dnn);

        // The AMF was notified that the SM context is released (TS 23.502
        // section 4.3.4.2, step 11), so remove it. Otherwise it stays in the
        // SMF until the UE asks again for the same PDU Session ID.
        try {
          smf_app_inst->remove_scid_2_smf_context(
              (scid_t) std::stoul(smreq->scid, nullptr, 10));
        } catch (const std::exception& e) {
          Logger::smf_app().warn(
              "Invalid SMF Context ID %s", smreq->scid.c_str());
        }
        remove_pdu_session(sm_context_req_msg.get_pdu_session_id());

        // display info
        Logger::smf_app().info("SMF context: \n %s", toString().c_str());

        // don't need to create a procedure to update UPF
        pdu_session_release_procedure = true;

      } break;
      default: {
        Logger::smf_app().warn("Unknown message type %d", message_type);
        // TODO:
      }
    }  // end switch
  }

  // Step 2.2. Decode N2 (if content is available)
  std::string n2_sm_info_type_str   = {};
  std::string n2_sm_information     = {};
  n2_sm_info_type_e n2_sm_info_type = {};

  if (sm_context_req_msg.n2_sm_info_is_set()) {
    // get necessary information (N2 SM information)
    n2_sm_info_type_str = smreq->req.get_n2_sm_info_type();
    n2_sm_information   = smreq->req.get_n2_sm_information();
    n2_sm_info_type = smf_app_inst->n2_sm_info_type_str2e(n2_sm_info_type_str);

    // decode N2 SM Info
    switch (n2_sm_info_type) {
      case n2_sm_info_type_e::PDU_RES_SETUP_RSP: {
        // PDU Session Resource Setup Response Transfer is included in the
        // following procedures:  1 - UE-Requested PDU Session Establishment
        // procedure (Section 4.3.2.2.1@3GPP TS 23.502)  2 - UE Triggered
        // Service Request Procedure (step 2)
        //
        // With paging enabled this response can also be the answer to a page,
        // a duplicate of one, or a leftover from an earlier page
        const bool paging_enabled = smf_cfg->smf()->get_paging().enable();

        // The gNB is asked twice per page, so drop the second successful
        // response before the gate and before the decode. Once the user plane
        // is up again (state is ACTIVATED), which is the only thing
        // that tells this response from an ordinary step 2. Otherwise it falls
        // into the establishment branch below, re-registers the session with
        // the UDM and creates rules on live, non-zero edge IDs.
        if (paging_enabled and
            (sp->get_upCnx_state() == upCnx_state_e::UPCNX_STATE_ACTIVATED)) {
          Logger::smf_app().warn(
              "PDU_RES_SETUP_RSP ignored: the user plane of this session is "
              "already ACTIVATED (duplicate response for a completed page), "
              "SEID " SEID_FMT,
              sp->seid);
          nlohmann::json json_data = {};
          json_data["upCnxState"]  = "ACTIVATED";
          sm_context_resp_pending->res.set_json_data(json_data);
          sm_context_resp_pending->res.set_http_code(http_status_code::OK);
          break;  // update_upf stays false
        }

        // DEACTIVATED with a paging rule armed means no page of ours is in
        // flight and a fresh rule is already armed, so this response is left
        // over from an earlier or abandoned page. try_begin_activation()
        // rejects it; without this arm it would fall into the establishment
        // branch and re-register the session with the UDM.
        if (paging_enabled and
            (sp->get_upCnx_state() ==
             upCnx_state_e::UPCNX_STATE_DEACTIVATED) and
            sp->is_paging_armed()) {
          Logger::smf_app().warn(
              "PDU_RES_SETUP_RSP ignored: stale response, this session is "
              "DEACTIVATED with a fresh paging rule armed, SEID " SEID_FMT,
              sp->seid);
          nlohmann::json json_data = {};
          json_data["upCnxState"]  = "DEACTIVATED";
          json_data["cause"]       = "INSUFFICIENT_UP_RESOURCES";
          sm_context_resp_pending->res.set_json_data(json_data);
          sm_context_resp_pending->res.set_http_code(http_status_code::OK);
          break;  // update_upf stays false
        }

        Logger::smf_app().info("PDU Session Resource Setup Response Transfer");

        if (!handle_pdu_session_resource_setup_response_transfer(
                n2_sm_information, smreq)) {
          // unsubscribes to the modifications of Session Management
          // Subscription data for the corresponding (SUPI, DNN, S-NSSAI of the
          // HPLMN)
          std::string key                             = {};
          oai::_3gpp::model::Snssai snssai_3gpp_model = {};
          xgpp_conv::snssai_to_model(sp.get()->get_snssai(), snssai_3gpp_model);
          smf_app_inst->get_dnn_snssai_key(
              sp.get()->get_dnn(), snssai_3gpp_model, key);
          std::shared_ptr<oai::_3gpp::model::SdmSubscription> sdm_subscription =
              {};
          get_sdm_subscription(key, sdm_subscription);
          if (sdm_subscription)
            unsubscribe_sdm_subscriptions(supi, sdm_subscription);

          return false;
        }

        // A compare-and-set, not a read: the procedure that carries the
        // session modification is only registered at the end of this
        // function, and another thread can act in that interval.
        // paging_n4_busy is set under the same lock as the test.
        bool paging_n4_busy = false;
        if (sp->try_begin_activation(paging_n4_busy)) {
          procedure_type = session_management_procedures_type_e::
              SERVICE_REQUEST_UE_TRIGGERED_STEP2;
          Logger::smf_app().info(
              "UE-Triggered Service Request, processing N2 SM Information");
          // need to update UPF accordingly
          update_upf = true;
        } else if (paging_n4_busy) {
          // One of our own N4 procedures is on the wire. Refuse rather than
          // admit a second live procedure on the same PFCP session, and leave
          // the stage alone so its owner still closes it.
          Logger::smf_app().info(
              "PDU_RES_SETUP_RSP refused: an N4 procedure of this paging "
              "cycle is still outstanding, SEID " SEID_FMT,
              sp->seid);
          nlohmann::json json_data = {};
          json_data["upCnxState"]  = "DEACTIVATED";
          json_data["cause"]       = "INSUFFICIENT_UP_RESOURCES";
          sm_context_resp_pending->res.set_json_data(json_data);
          sm_context_resp_pending->res.set_http_code(http_status_code::OK);
          break;  // update_upf stays false
        } else {
          procedure_type = session_management_procedures_type_e::
              PDU_SESSION_ESTABLISHMENT_UE_REQUESTED;
          Logger::smf_app().info(
              "PDU Session Establishment Request, processing N2 SM "
              "Information");
          // need to update UPF accordingly
          update_upf = true;
        }
      } break;

      case n2_sm_info_type_e::PDU_RES_SETUP_FAIL: {
        // PDU Session Establishment procedure
        // PDU Session Resource Setup Unsuccessful Transfer

        // With paging enabled this failure can belong to a service request
        // (paged or UE-triggered) rather than to an establishment. The handler
        // at the end of this arm would answer 403 with a NAS Establishment
        // Reject, which the AMF forwards to the UE and which releases the
        // session, so none of the paging cases below reaches it: they answer
        // 200 with the resulting upCnxState and no N1.
        //
        // The gNB is asked twice per page (once from our answer to the
        // ACTIVATING /modify, once from the blob the AMF buffered) and refuses
        // the second ask with cause multiple-PDU-session-ID-instances
        // (TS 38.413 §8.2.1.4), which the AMF relays as a PDU_RES_SETUP_FAIL
        // even though the page succeeded. Any other failure while the page
        // waits for its N2 response is genuine: no successful response will
        // follow, so the cycle is unwound to DEACTIVATED.
        if (smf_cfg->smf()->get_paging().enable()) {
          const paging_stage_e fail_stage = sp->get_paging_stage();
          const upCnx_state_e fail_state  = sp->get_upCnx_state();

          // The ask the gNB refused, and why. An undecodable transfer cannot
          // be told apart from a genuine failure, and treating it as one is
          // what keeps the session pageable.
          bool duplicate_ask     = false;
          std::string fail_cause = "undecodable transfer";
          auto decoded_fail =
              std::make_shared<PduSessionResourceSetupUnsuccessfulTransfer>();
          if (smf_n2::get_instance().decode_n2_sm_information(
                  decoded_fail, n2_sm_information) != KEncodeDecodeError) {
            duplicate_ask =
                (decoded_fail->getChoiceOfCause() ==
                 Ngap_Cause_PR_radioNetwork) and
                (decoded_fail->getCause() ==
                 Ngap_CauseRadioNetwork_multiple_PDU_session_ID_instances);
            fail_cause = "NGAP cause group " +
                         std::to_string(decoded_fail->getChoiceOfCause()) +
                         " value " + std::to_string(decoded_fail->getCause());
          }

          bool handled              = true;
          bool unwound              = false;
          upCnx_state_e reply_state = fail_state;
          if ((fail_state == upCnx_state_e::UPCNX_STATE_ACTIVATED) or
              (fail_stage == paging_stage_e::AWAITING_DOWNLINK_N4_RSP)) {
            // A PDU_RES_SETUP_RSP has already been accepted for this
            // activation: this is the refusal of the other ask
            Logger::smf_app().warn(
                "PDU_RES_SETUP_FAIL ignored (%s): a setup response has already "
                "been accepted for this session, SEID " SEID_FMT,
                fail_cause.c_str(), sp->seid);
          } else if (fail_stage == paging_stage_e::AWAITING_N2_SETUP_RSP) {
            if (duplicate_ask) {
              // The gNB already holds the session from the other ask, whose
              // PDU_RES_SETUP_RSP is still to come
              Logger::smf_app().warn(
                  "PDU_RES_SETUP_FAIL ignored (%s): the gNB refused the second "
                  "ask of this page, SEID " SEID_FMT,
                  fail_cause.c_str(), sp->seid);
            } else if (smf_app_inst->abandon_paging_n2_wait(
                           sp->seid, sp->get_paging_trxn_id(),
                           "PDU_RES_SETUP_FAIL (" + fail_cause + ")")) {
              unwound     = true;
              reply_state = upCnx_state_e::UPCNX_STATE_DEACTIVATED;
            } else {
              // The cycle moved on in the meantime; report where it is now
              reply_state = sp->get_upCnx_state();
            }
          } else if (fail_state == upCnx_state_e::UPCNX_STATE_ACTIVATING) {
            // A UE-triggered service request: only one ask, so the failure is
            // genuine. The compare-and-set refuses when a page has started
            // meanwhile; that page then sends its own ask.
            if (sp->try_abandon_service_request_activation()) {
              Logger::smf_app().warn(
                  "PDU_RES_SETUP_FAIL (%s): the UE-triggered service request "
                  "failed, SEID " SEID_FMT " back to DEACTIVATED",
                  fail_cause.c_str(), sp->seid);
              unwound     = true;
              reply_state = upCnx_state_e::UPCNX_STATE_DEACTIVATED;
            } else {
              reply_state = sp->get_upCnx_state();
            }
          } else if (sp->is_paging_armed()) {
            // DEACTIVATED with a paging rule armed: no activation is in
            // flight, so this is left over from an earlier one (for example
            // the refused second ask, arriving after the next AN release). An
            // establishing session never holds a paging rule, so a genuine
            // establishment failure still reaches the reject below.
            Logger::smf_app().warn(
                "PDU_RES_SETUP_FAIL ignored (%s): stale, no activation of this "
                "session is in flight, SEID " SEID_FMT,
                fail_cause.c_str(), sp->seid);
          } else {
            handled = false;
          }

          if (handled) {
            nlohmann::json json_data = {};
            json_data["upCnxState"] =
                (reply_state == upCnx_state_e::UPCNX_STATE_ACTIVATED) ?
                    "ACTIVATED" :
                (reply_state == upCnx_state_e::UPCNX_STATE_ACTIVATING) ?
                    "ACTIVATING" :
                    "DEACTIVATED";
            if (unwound) json_data["cause"] = "INSUFFICIENT_UP_RESOURCES";
            sm_context_resp_pending->res.set_json_data(json_data);
            sm_context_resp_pending->res.set_http_code(http_status_code::OK);
            break;  // update_upf stays false; no N1
          }
        }

        Logger::smf_app().info(
            "PDU Session Resource Setup Unsuccessful Transfer");

        if (!handle_pdu_session_resource_setup_unsuccessful_transfer(
                n2_sm_information, smreq)) {
          // TODO:
          return false;
        }
        // don't need to update UPF
      } break;

      case n2_sm_info_type_e::PDU_RES_MOD_RSP: {
        // PDU Session Modification procedure (UE-initiated,
        // Section 4.3.3.2@3GPP TS 23.502 or SMF-Requested)(Step 2)

        Logger::smf_app().info(
            "PDU Session Modification Procedure, processing N2 SM "
            "Information");
        procedure_type = session_management_procedures_type_e::
            PDU_SESSION_MODIFICATION_UE_INITIATED_STEP2;

        if (!handle_pdu_session_resource_modify_response_transfer(
                n2_sm_information, smreq)) {
          // TODO:
          return false;
        }
        // need to update UPF accordingly
        update_upf = true;
      } break;

      case n2_sm_info_type_e::PDU_RES_MOD_FAIL: {
        // PDU Session Modification procedure

        Logger::smf_app().info("PDU_RES_MOD_FAIL");
        // TODO: To be completed
      } break;

      case n2_sm_info_type_e::PDU_RES_REL_RSP: {
        // PDU Session Release procedure (UE-initiated, Section 4.3.4.2@3GPP
        // TS 23.502 or SMF-Requested)(Step 2)
        Logger::smf_app().info(
            "PDU Session Release (UE-initiated), processing N2 SM "
            "Information");

        procedure_type = session_management_procedures_type_e::
            PDU_SESSION_RELEASE_UE_REQUESTED_STEP2;

        if (!handle_pdu_session_resource_release_response_transfer(
                n2_sm_information, smreq, sp)) {
          // TODO:
          return false;
        }

        sm_context_resp_pending->session_procedure_type =
            session_management_procedures_type_e::
                PDU_SESSION_RELEASE_UE_REQUESTED_STEP2;

        // Update PDU session status to PDU_SESSION_INACTIVE
        sp.get()->set_pdu_session_status(pdu_session_status_t::Inactive);

        // don't need to create a procedure to update UPF
        pdu_session_release_procedure = true;
      } break;

      // Xn Handover
      case n2_sm_info_type_e::PATH_SWITCH_REQ: {
        // Xn based inter NG-RAN handover (Section 4.9.1.2@3GPP TS 23.502
        // V16.0.0)

        Logger::smf_app().info(
            "Xn based inter NG-RAN Handover, processing N2 SM Information");
        procedure_type =
            session_management_procedures_type_e::HO_PATH_SWITCH_REQ;

        if (!handle_ho_path_switch_req(
                n2_sm_information, smreq, sm_context_resp_pending, sp)) {
          // TODO:
          return false;
        }
        // need to update UPF accordingly
        update_upf = true;
      } break;

      // N2 Handover
      case n2_sm_info_type_e::HANDOVER_REQUIRED: {
        // Inter NG-RAN node N2 based handover (Section 4.9.1.3@3GPP TS 23.502
        // V16.0.0)

        Logger::smf_app().info(
            "Inter NG-RAN node N2 based handover (Handover Preparation, Step "
            "1), processing N2 SM "
            "Information");
        procedure_type =
            session_management_procedures_type_e::N2_HO_PREPARATION_PHASE_STEP1;

        if (!handle_ho_preparation_request(
                n2_sm_information, smreq, sm_context_resp_pending, sp)) {
          // TODO:
          return false;
        }
        // Don't need to update UPF since we use the same UPF for now
        // TODO: use another UPF
        update_upf = false;
      } break;

      case n2_sm_info_type_e::HANDOVER_REQ_ACK: {
        // Inter NG-RAN node N2 based handover (Section 4.9.1.3@3GPP TS 23.502
        // V16.0.0)

        Logger::smf_app().info(
            "Inter NG-RAN node N2 based handover (Handover Preparation, Step "
            "2), processing N2 SM "
            "Information");
        procedure_type =
            session_management_procedures_type_e::N2_HO_PREPARATION_PHASE_STEP2;

        if (!handle_ho_preparation_request_ack(
                n2_sm_information, smreq, sm_context_resp_pending, sp)) {
          // TODO:
          return false;
        }
        // Update UPF with new DL Tunnel
        update_upf = true;
      } break;

      case n2_sm_info_type_e::HANDOVER_RES_ALLOC_FAIL: {
        // Inter NG-RAN node N2 based handover (Section 4.9.1.3@3GPP TS 23.502
        // V16.0.0)

        Logger::smf_app().info(
            "Inter NG-RAN node N2 based handover (Handover Preparation, Step "
            "2), processing N2 SM "
            "Information");
        procedure_type =
            session_management_procedures_type_e::N2_HO_PREPARATION_PHASE_STEP2;

        if (!handle_ho_preparation_request_fail(
                n2_sm_information, smreq, sm_context_resp_pending, sp)) {
          // TODO:
          return false;
        }

        // TODO:
        // Update UPF with new DL Tunnel
        update_upf = false;
      } break;

      case n2_sm_info_type_e::SECONDARY_RAT_USAGE: {
        // Inter NG-RAN node N2 based handover (Section 4.9.1.3@3GPP TS 23.502
        // V16.0.0)
        if (sm_context_req_msg.ho_state_is_set()) {
          std::string ho_state = sm_context_req_msg.get_ho_state();
          if (ho_state.compare("COMPLETED") == 0) {
            // TODO:
          }
        }
      } break;

      case n2_sm_info_type_e::PDU_RES_NTY: {
        // PDU Session Resource Notify (from AN to AMF/SMF, Section 8.2.4
        // @3GPP TS 38.413) PDU Session Resource Notify Transfer
        // TODO: to be completed
      } break;

      case n2_sm_info_type_e::PDU_RES_NTY_REL: {
        // PDU Session Resource Notify (from AN to AMF/SMF, Section 8.2.4
        // @3GPP TS 38.413) PDU Session Resource Notify Released Transfer
        // TODO: to be completed
      } break;

      default: {
        Logger::smf_app().warn(
            "Unknown N2 SM info type %d", (int) n2_sm_info_type);
      }

    }  // end switch
  }

  // Step 3. For Service Request
  if (!sm_context_req_msg.n1_sm_msg_is_set() and
      !sm_context_req_msg.n2_sm_info_is_set() and
      sm_context_req_msg.upCnx_state_is_set()) {
    std::string up_cnx_state = {};
    sm_context_req_msg.get_upCnx_state(up_cnx_state);

    if (boost::iequals(up_cnx_state, "DEACTIVATED")) {
      Logger::smf_app().info(
          "Deactivation of User Plane connectivity of a PDU session");
      procedure_type = session_management_procedures_type_e::
          PDU_SESSION_RELEASE_AN_INITIATED;
      if (!handle_an_release(smreq, sm_context_resp_pending, sp)) {
        // TODO:
        return false;
      }
      // need to update UPF: the AN release tears the user plane down (and,
      // with paging enabled, arms the notification rule in the same message)
      update_upf = true;
    } else if (boost::iequals(up_cnx_state, "ACTIVATING")) {
      Logger::smf_app().info("Service Request (UE-triggered, step 1)");
      // The AMF sends this /modify both for an ordinary UE-triggered service
      // request and when the UE answers a SMF-initiated page; nothing on the
      // wire tells the two apart, only the paging stage does. With paging
      // disabled the stage is never anything but IDLE, but it is still read
      // behind the config knob so that only the last branch is reachable.
      const paging_stage_e stage = smf_cfg->smf()->get_paging().enable() ?
                                       sp->get_paging_stage() :
                                       paging_stage_e::IDLE;

      if (stage == paging_stage_e::AWAITING_N2_SETUP_RSP) {
        // The UE answered a page: send no N4 at all. The paging procedure
        // already created the uplink rules under the F-TEID the AMF is about
        // to advertise to the gNB, and STEP1 has no Remove and reuses those
        // live rule IDs and that same F-TEID, so it would Create a duplicate
        // PDR; the UPF stacks duplicates and the stale one then wins for good.
        // handle_service_request() reads the same edge->fteid, so the answer
        // still names the tunnel that is already set up.
        procedure_type = session_management_procedures_type_e::
            SERVICE_REQUEST_UE_TRIGGERED_STEP1;
        if (!handle_service_request(
                n2_sm_info, smreq, sm_context_resp_pending, sp)) {
          // TODO:
          return false;
        }
        Logger::smf_app().info(
            "Service Request (UE-triggered, step 1): the UE answered a page, "
            "the uplink N4 modification has already run, no N4 is sent, "
            "SEID " SEID_FMT,
            sp->seid);
        // The stage stays AWAITING_N2_SETUP_RSP: the PDU_RES_SETUP_RSP and the
        // downlink N4 modification still have to run, and the gate there is
        // what closes it. No procedure is registered to unwind.
        update_upf = false;

      } else if (stage != paging_stage_e::IDLE) {
        // One of our own N4 procedures is on the wire. Refuse with a 4xx
        // SmContextUpdateError carrying upCnxState DEACTIVATED, per
        // TS 29.502 5.2.2.3.2.2 step 2b: the AMF reads a 2xx as success,
        // stores ACTIVATED and never sends this /modify again. And while the
        // uplink N4 modification is outstanding edge->fteid is not harvested
        // yet, so the PDU_RES_SETUP_REQ would carry a zero tunnel.
        //
        // Nothing reads procedure_type on this arm today, but left at its
        // initialiser the refusal would classify as
        // PDU_SESSION_ESTABLISHMENT_UE_REQUESTED, whose error path builds a
        // PDU Session Establishment Reject.
        procedure_type = session_management_procedures_type_e::
            SERVICE_REQUEST_UE_TRIGGERED_STEP1;
        Logger::smf_app().warn(
            "Service Request (UE-triggered, step 1) refused: a PFCP session "
            "modification for this PDU session is already outstanding, "
            "SEID " SEID_FMT,
            sp->seid);
        oai::_3gpp::model::SmContextUpdateError update_error = {};
        oai::_3gpp::model::ExtProblemDetails problem_details = {};
        problem_details.setCause(protocol_application_error_to_string(
            protocol_application_error::UNSPECIFIED_MSG_FAILURE));
        problem_details.setStatus(http_status_code::BAD_REQUEST);
        problem_details.setDetail(
            "A PFCP session modification for this PDU session is already "
            "outstanding");
        update_error.setError(problem_details);
        oai::_3gpp::model::UpCnxState deactivated = {};
        deactivated.setEnumValue(oai::_3gpp::model::UpCnxState_anyOf::
                                     eUpCnxState_anyOf::DEACTIVATED);
        update_error.setUpCnxState(deactivated);
        nlohmann::json json_data = {};
        to_json(json_data, update_error);
        sm_context_resp_pending->res.set_json_data(json_data);
        sm_context_resp_pending->res.set_json_format(
            "application/problem+json");
        sm_context_resp_pending->res.set_http_code(
            http_status_code::BAD_REQUEST);
        // No procedure is registered, and the stage is left as the running
        // paging procedure set it: that procedure still owns it.
        update_upf = false;

      } else {
        // An ordinary UE-triggered service request.
        procedure_type = session_management_procedures_type_e::
            SERVICE_REQUEST_UE_TRIGGERED_STEP1;
        if (!handle_service_request(
                n2_sm_info, smreq, sm_context_resp_pending, sp)) {
          // TODO:
          return false;
        }
        update_upf = true;
      }
    } else {
      // TODO:
      Logger::smf_app().warn(
          "Invalid value for UpCnxState %s", up_cnx_state.c_str());
      return false;
    }
  }

  // Step 4. For AMF-initiated Session Release (with release indication)
  if (sm_context_req_msg.release_is_set()) {
    procedure_type =
        session_management_procedures_type_e::PDU_SESSION_RELEASE_AMF_INITIATED;
    // get QFIs associated with PDU session ID
    //    std::vector<smf_qos_flow> qos_flows = {};
    //    sp.get()->get_qos_flows(qos_flows);
    //    for (auto i : qos_flows) {
    //      smreq->req.add_qfi(i.qfi.qfi);
    //    }
    std::vector<pfcp::qfi_t> qfis = sp->get_session_handler()->get_all_qfis();
    for (const auto& qfi : qfis) {
      smreq->req.add_qfi(qfi.qfi);
    }

    // need update UPF
    update_upf                    = true;
    pdu_session_release_procedure = true;
  }

  // Step 5. N2 Handover Execution/Cancellation
  if (sm_context_req_msg.ho_state_is_set() or
      sm_context_req_msg.n2_sm_info_is_set()) {
    std::string ho_state = sm_context_req_msg.get_ho_state();

    // Handover Execution
    if (ho_state.compare("COMPLETED") == 0 or
        n2_sm_info_type == n2_sm_info_type_e::SECONDARY_RAT_USAGE) {
      Logger::smf_app().info(
          "Inter NG-RAN node N2 based handover (Handover execution, "
          "processing N2 SM Information");
      procedure_type =
          session_management_procedures_type_e::N2_HO_EXECUTION_PHASE;

      if (!handle_ho_execution(
              n2_sm_information, smreq, sm_context_resp_pending, sp)) {
        // TODO:
        return false;
      }

      // TODO:
      // Update UPF with new DL Tunnel
      update_upf = false;
    }

    // Handover Cancellation
    if (ho_state.compare("CANCELLED") == 0) {
      if (!handle_ho_cancellation(
              n2_sm_information, smreq, sm_context_resp_pending, sp)) {
        // TODO:
        return false;
      }
      update_upf = false;
    }
  }

  // For PCF-initiated SM Policy Association Modification
  if (smreq->session_procedure_type ==
      session_management_procedures_type_e::
          PDU_SESSION_MODIFICATION_PCF_INITIATED) {
    // PCF Policy Decision Processing
    // Standards:
    //   - TS 29.512 §4.2.3.2 (PCF-initiated SM Policy Association Modification)
    //   - TS 29.512 §5.6.2.4 (SmPolicyDecision data structure)
    //   - TS 29.512 §5.6.2.6 (PccRule data structure)
    //   - TS 29.512 §5.6.2.8 (QosData data structure)

    nlohmann::json policy_json = {};
    smreq->req.get_json_data(policy_json);

    // Parse the SmPolicyDecision from PCF notification
    SmPolicyDecision new_policy_decision = {};
    bool policy_parsed = smf_policy_manager::parse_policy_decision(
        policy_json, new_policy_decision);

    if (policy_parsed) {
      SmPolicyDecision current_policy =
          sp->policy_ptr ? sp->policy_ptr->decision : SmPolicyDecision{};

      // UpdateNotify may omit unchanged policy sections. Keep those sections
      // in the effective decision so a QoS-only update cannot delete all PCC
      // rules (or vice versa) when we commit the accepted policy.
      if (!new_policy_decision.pccRulesIsSet() &&
          current_policy.pccRulesIsSet())
        new_policy_decision.setPccRules(current_policy.getPccRules());
      if (!new_policy_decision.qosDecsIsSet() && current_policy.qosDecsIsSet())
        new_policy_decision.setQosDecs(current_policy.getQosDecs());

      smf_policy_delta policy_delta_smf = smf_policy_manager::compute_delta(
          current_policy, new_policy_decision);

      // Validate policy decision
      smf_policy_report validation_result = smf_policy_manager::validate_policy(
          new_policy_decision, policy_delta_smf);

      // Check if there are any validation failures
      if (!validation_result.rule_reports.empty() &&
          new_policy_decision.pccRulesIsSet()) {
        // Check if ALL rules failed validation
        if (new_policy_decision.getPccRules().size() ==
            validation_result.effected_rule_ids.size()) {
          Logger::smf_app().error(
              "PCF policy decision validation failed for ALL rules, rejecting "
              "update");
          smf_app_inst->trigger_sm_policy_update_notify_error_response(
              http_status_code::BAD_REQUEST,
              smf_server_application_error_e::RULE_PERMANENT_ERROR,
              validation_result.rule_reports,
              validation_result.session_rule_reports, smreq->pid);
          return true;
        } else {
          // Partial failure - some rules failed but not all
          partial_success_report = validation_result;
          Logger::smf_app().warn(
              "PCF policy decision has %zu failed rule(s), but not all rules "
              "failed. "
              "Continuing with valid rules.",
              validation_result.effected_rule_ids.size());

          // Keep the last accepted state for a failed modification. Removing
          // it from the pending decision would make a live UPF flow disappear
          // from SMF policy state and cause a duplicate add on the next update.
          if (new_policy_decision.pccRulesIsSet()) {
            auto pcc_rules           = new_policy_decision.getPccRules();
            auto qos_decs            = new_policy_decision.qosDecsIsSet() ?
                                           new_policy_decision.getQosDecs() :
                                           std::map<std::string, QosData>{};
            const auto current_rules = current_policy.pccRulesIsSet() ?
                                           current_policy.getPccRules() :
                                           std::map<std::string, PccRule>{};
            const auto current_qos   = current_policy.qosDecsIsSet() ?
                                           current_policy.getQosDecs() :
                                           std::map<std::string, QosData>{};
            for (const auto& failed_rule_id :
                 validation_result.effected_rule_ids) {
              const auto current_rule = current_rules.find(failed_rule_id);
              if (current_rule == current_rules.end()) {
                pcc_rules.erase(failed_rule_id);
                continue;
              }
              pcc_rules[failed_rule_id] = current_rule->second;
              if (current_rule->second.refQosDataIsSet()) {
                for (const auto& qos_id :
                     current_rule->second.getRefQosData()) {
                  const auto old_qos = current_qos.find(qos_id);
                  if (old_qos != current_qos.end())
                    qos_decs[qos_id] = old_qos->second;
                }
              }
            }
            new_policy_decision.setPccRules(pcc_rules);
            if (!qos_decs.empty()) new_policy_decision.setQosDecs(qos_decs);

            Logger::smf_app().info(
                "Retained the last accepted state for %zu failed rule(s); %zu "
                "rules remain in the pending policy",
                validation_result.effected_rule_ids.size(), pcc_rules.size());
          }

          // Recompute after restoring failed modifications so neither their
          // PCC rule nor their QoS data reaches the UPF transaction.
          policy_delta_smf = smf_policy_manager::compute_delta(
              current_policy, new_policy_decision);
        }
      }

      // Determine if UPF update is required
      if (policy_delta_smf.requires_upf_update()) {
        Logger::smf_app().info(
            "PCF policy delta requires UPF update: %s",
            policy_delta_smf.to_string().c_str());

        // Get rule_to_qfi_map from session's UPF graph
        pcc_rule_qfi_map rule_to_qfi_map;
        if (sp && sp->get_session_handler() &&
            sp->get_session_handler()->get_session_graph()) {
          auto session_graph = sp->get_session_handler()->get_session_graph();
          rule_to_qfi_map    = session_graph->get_pcc_rule_to_qfi_map();

          // Advertise on the N11/N2 leg the flow(s) we add and modify on the
          // UPF (released flows are carried separately via the release
          // machinery)
          policy_delta =
              std::make_optional(smf_policy_manager::convert_to_upf_delta(
                  policy_delta_smf, new_policy_decision, rule_to_qfi_map));

          std::set<std::string> qfi_exhausted_rules;
          for (auto& change : policy_delta->to_add) {
            // Allocate QFI if not already assigned
            uint8_t qfi_to_use = change.qfi;
            if (qfi_to_use == 0 && session_graph) {
              qfi_to_use = session_graph->generate_qfi();
              // The allocator only hands out QFIs of this PDU session that no
              // flow holds, within the 6 bit range of TS 29.244 §8.2.89, so 0
              // means every one of the session's 63 QFIs is in use.
              if (qfi_to_use == 0) {
                Logger::smf_app().error(
                    "QFI pool exhausted, cannot add flow for rule '%s'",
                    change.pcc_rule_id.c_str());
                qfi_exhausted_rules.insert(change.pcc_rule_id);
                continue;
              }
              change.qfi = qfi_to_use;
              // Register the PCC rule to QFI mapping
              session_graph->register_pcc_rule_qfi(
                  change.pcc_rule_id, qfi_to_use);
              Logger::smf_app().debug(
                  "Allocated QFI=%d for PCC rule '%s'", qfi_to_use,
                  change.pcc_rule_id.c_str());
            }
          }

          // A rule without a QFI reaches neither the UPF nor the UE, so drop it
          // from the delta and from the policy decision, and report it back to
          // the PCF. Standards: TS 29.512 §5.6.3.9 (FailureCode RES_ALLO_FAIL)
          if (!qfi_exhausted_rules.empty()) {
            policy_delta->to_add.erase(
                std::remove_if(
                    policy_delta->to_add.begin(), policy_delta->to_add.end(),
                    [&qfi_exhausted_rules](const qos_flow_change& change) {
                      return qfi_exhausted_rules.count(change.pcc_rule_id) > 0;
                    }),
                policy_delta->to_add.end());

            if (new_policy_decision.pccRulesIsSet()) {
              auto pcc_rules = new_policy_decision.getPccRules();
              for (const auto& rule_id : qfi_exhausted_rules) {
                pcc_rules.erase(rule_id);
              }
              new_policy_decision.setPccRules(pcc_rules);
            }

            RuleReport rule_report;
            rule_report.setPccRuleIds(std::vector<std::string>(
                qfi_exhausted_rules.begin(), qfi_exhausted_rules.end()));
            RuleStatus rule_status;
            rule_status.setEnumValue(
                RuleStatus_anyOf::eRuleStatus_anyOf::INACTIVE);
            rule_report.setRuleStatus(rule_status);
            FailureCode failure_code;
            failure_code.setEnumValue(
                FailureCode_anyOf::eFailureCode_anyOf::RES_ALLO_FAIL);
            rule_report.setFailureCode(failure_code);

            smf_policy_report qfi_failure_report;
            qfi_failure_report.rule_reports.push_back(rule_report);
            qfi_failure_report.effected_rule_ids = qfi_exhausted_rules;
            partial_success_report.merge(qfi_failure_report);

            Logger::smf_app().warn(
                "Could not allocate a QFI for %zu PCC rule(s), reporting them "
                "as inactive",
                qfi_exhausted_rules.size());
          }

          // Store the cleaned policy decision (failed and unallocatable rules
          // removed) for commit-on-success after N4 confirms
          pending_policy_decision = new_policy_decision;

          for (const auto& flow : policy_delta->to_remove) {
            smreq->req.add_qfi(flow.qfi);
          }

          for (const auto& change : policy_delta->to_modify) {
            smreq->req.add_qfi(change.qfi);
          }

          Logger::smf_app().info(
              "Added QFIs to request: %zu to remove, %zu to modify",
              policy_delta->to_remove.size(), policy_delta->to_modify.size());

          // A delta that resolves to no UPF action must not trigger an N4
          // Session Modification: the request would carry neither IEs nor
          // QFIs, and the empty QFI list later fails the QFI check and
          // reports an error to the PCF although the new policy decision was
          // already committed. Settle it here instead.
          const bool upf_action_required = !policy_delta->to_add.empty() or
                                           !policy_delta->to_modify.empty() or
                                           !policy_delta->to_remove.empty();

          if (upf_action_required) {
            update_upf = true;
          } else {
            update_upf = false;
            Logger::smf_app().warn(
                "PCF policy delta resolves to no UPF action (%s), committing "
                "the policy decision without an N4 Session Modification",
                policy_delta_smf.to_string().c_str());

            if (sp->policy_ptr) {
              sp->policy_ptr->decision = new_policy_decision;
            }
            pending_policy_decision.reset();

            // Rules dropped during validation still have to be reported
            if (!partial_success_report.all_rules_valid()) {
              smf_app_inst->trigger_sm_policy_update_notify_error_response(
                  http_status_code::INTERNAL_SERVER_ERROR,
                  smf_server_application_error_e::RULE_PERMANENT_ERROR,
                  partial_success_report.rule_reports,
                  partial_success_report.session_rule_reports, smreq->pid);
              return true;
            }
          }
        } else {
          Logger::smf_app().warn(
              "Session graph not available, cannot determine rule to QFI "
              "mapping. UPF update may be incomplete.");
          update_upf = false;
        }
      } else {
        Logger::smf_app().info(
            "PCF policy delta does not require UPF update (no QoS changes)");
        update_upf = false;
      }
    } else {
      Logger::smf_app().warn(
          "PCF UpdateNotify without valid smPolicyDecision; ");
      update_upf = false;
    }

    // Set procedure type for PCF-initiated modification path
    procedure_type = session_management_procedures_type_e::
        PDU_SESSION_MODIFICATION_PCF_INITIATED;
    pdu_session_release_procedure = false;
  }

  // Step 5. Create a procedure for update SM context and let the procedure
  // handle the request if necessary
  if (update_upf) {
    if (!pdu_session_release_procedure) {
      auto proc = std::make_shared<session_update_sm_context_procedure>(sp);
      std::shared_ptr<smf_procedure> sproc = proc;
      proc->session_procedure_type         = procedure_type;
      if (policy_delta) {
        proc->policy_delta_upf = std::move(*policy_delta);
      }
      if (!partial_success_report.all_rules_valid()) {
        proc->partial_success_report = std::move(partial_success_report);
      }
      // For PCF-initiated: pass the cleaned policy decision for
      // commit-on-success
      if (pending_policy_decision.has_value()) {
        proc->pending_policy_decision = std::move(pending_policy_decision);
      }

      insert_procedure(sproc);
      if (proc->run(smreq, sm_context_resp_pending, shared_from_this()) ==
          smf_procedure_code::ERROR) {
        // error
        Logger::smf_app().info(
            "PDU Update SM Context Request procedure failed (session "
            "procedure "
            "type %s)",
            session_management_procedures_type_e2str
                .at(static_cast<int>(procedure_type))
                .c_str());
        remove_procedure(sproc.get());

        // Give the stage back when the procedure never started:
        // try_begin_activation() may have taken AWAITING_DOWNLINK_N4_RSP and
        // nothing else would ever close it. A no-op on a non-paged service
        // request, where the stage is already IDLE.
        if (procedure_type == session_management_procedures_type_e::
                                  SERVICE_REQUEST_UE_TRIGGERED_STEP2) {
          sp->end_paging(/* keep_armed = */ sp->is_paging_armed());
        }

        // send error to AMF according to the procedure
        switch (procedure_type) {
          case session_management_procedures_type_e::
              PDU_SESSION_ESTABLISHMENT_UE_REQUESTED: {
            // PDU Session Establishment Reject
            if (smf_n1::get_instance()
                    .create_n1_pdu_session_establishment_reject(
                        sm_context_req_msg, n1_sm_msg,
                        k5gsmCauseNetworkFailure)) {
              conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
              // trigger to send reply to the NF consumer (AMF)
              smf_app_inst->trigger_update_context_error_response(
                  http_status_code::FORBIDDEN,
                  PDU_SESSION_APPLICATION_ERROR_PEER_NOT_RESPONDING,
                  smreq->pid);
            } else {
              smf_app_inst->trigger_http_response(
                  http_status_code::INTERNAL_SERVER_ERROR, smreq->pid,
                  N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE);
            }
          } break;

          case session_management_procedures_type_e::
              SERVICE_REQUEST_UE_TRIGGERED_STEP1:
          case session_management_procedures_type_e::
              PDU_SESSION_MODIFICATION_SMF_REQUESTED:
          case session_management_procedures_type_e::
              PDU_SESSION_MODIFICATION_AN_REQUESTED:
          case session_management_procedures_type_e::
              PDU_SESSION_MODIFICATION_PCF_INITIATED:
          case session_management_procedures_type_e::
              PDU_SESSION_MODIFICATION_UE_INITIATED_STEP2: {
            // trigger the reply to the NF consumer (AMF/PCF,..)
            smf_app_inst->trigger_update_context_error_response(
                http_status_code::FORBIDDEN,
                PDU_SESSION_APPLICATION_ERROR_PEER_NOT_RESPONDING, smreq->pid);
          } break;

          default: {
            // trigger the reply to the NF consumer
            smf_app_inst->trigger_update_context_error_response(
                http_status_code::FORBIDDEN,
                PDU_SESSION_APPLICATION_ERROR_PEER_NOT_RESPONDING, smreq->pid);
          }
        }
        return false;
      }
    } else {
      // UE-triggered PDU Session Release
      pdu_session_release_sm_context_request sm_context_rel_req_msg = {};

      sm_context_rel_req_msg.set_supi(sm_context_req_msg.get_supi());
      sm_context_rel_req_msg.set_pdu_session_id(
          sm_context_req_msg.get_pdu_session_id());
      sm_context_rel_req_msg.set_snssai(sm_context_req_msg.get_snssai());
      sm_context_rel_req_msg.set_dnn(sm_context_req_msg.get_dnn());
      sm_context_rel_req_msg.set_pti(sm_context_resp_pending->res.get_pti());

      // check if update message contain N2 SM info
      if (sm_context_req_msg.n2_sm_info_is_set()) {
        // get necessary information (N2 SM information)
        sm_context_rel_req_msg.set_n2_sm_information(
            smreq->req.get_n2_sm_information());
        sm_context_rel_req_msg.set_n2_sm_info_type(
            smreq->req.get_n2_sm_info_type());
      }

      // check if update message contain N1 SM Msg
      if (sm_context_req_msg.n1_sm_msg_is_set()) {
        sm_context_rel_req_msg.set_n1_sm_message(
            smreq->req.get_n1_sm_message());
      }

      // Create an itti_sbi_release_sm_context_request message and handling it
      // accordingly
      std::shared_ptr<itti_sbi_release_sm_context_request> smreq_release =
          std::make_shared<itti_sbi_release_sm_context_request>(
              TASK_SMF_APP, TASK_SMF_APP, smreq->pid, smreq->scid);
      smreq_release->req = sm_context_rel_req_msg;

      std::shared_ptr<itti_sbi_release_sm_context_response>
          sm_context_rel_resp_pending =
              std::make_shared<itti_sbi_release_sm_context_response>(
                  TASK_SMF_APP, TASK_SMF_APP, smreq_release->pid);

      sm_context_rel_resp_pending->res.set_http_code(http_status_code::OK);
      sm_context_rel_resp_pending->res.set_supi(
          sm_context_rel_req_msg.get_supi());
      sm_context_rel_resp_pending->res.set_cause(k5gsmCauseRequestAccepted);
      sm_context_rel_resp_pending->res.set_pdu_session_id(
          sm_context_rel_req_msg.get_pdu_session_id());
      sm_context_rel_resp_pending->res.set_snssai(
          sm_context_rel_req_msg.get_snssai());
      sm_context_rel_resp_pending->res.set_dnn(
          sm_context_rel_req_msg.get_dnn());
      sm_context_rel_resp_pending->res.set_pti(
          sm_context_rel_req_msg.get_pti());

      auto proc = std::make_shared<session_release_sm_context_procedure>(sp);
      std::shared_ptr<smf_procedure> sproc = proc;
      proc->session_procedure_type         = procedure_type;

      insert_procedure(sproc);

      if (proc->run(
              smreq_release, sm_context_rel_resp_pending, shared_from_this()) ==
          smf_procedure_code::ERROR) {
        Logger::smf_app().info(
            "PDU Release SM Context Request procedure failed");

        remove_procedure(sproc.get());
        // Trigger to send reply to AMF
        smf_app_inst->trigger_http_response(
            http_status_code::FORBIDDEN, smreq_release->pid,
            N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE);
        // TODO: set cause PDU_SESSION_APPLICATION_ERROR_PEER_NOT_RESPONDING

        return false;
      }
    }

  } else {
    Logger::smf_app().info(
        "Sending ITTI message %s to task TASK_SMF_APP to trigger response",
        sm_context_resp_pending->get_msg_name());
    int ret = itti_inst->send_msg(sm_context_resp_pending);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_SBI",
          sm_context_resp_pending->get_msg_name());
    }
    return true;
  }

  // TODO, Step 6
  /*  If the PDU Session establishment is not successful, the SMF informs the
   AMF by invoking Nsmf_PDUSession_SMContextStatusNotify (Release). The SMF
   also releases any N4 session(s) created, any PDU Session address if
   allocated (e.g. IP address) and releases the association with PCF, if any.
   In this case, step 19 is skipped. see step 18, section 4.3.2.2.1@3GPP
   TS 23.502)
   */
  return true;
}

//-------------------------------------------------------------------------------------
void smf_context::handle_pdu_session_release_sm_context_request(
    std::shared_ptr<itti_sbi_release_sm_context_request> smreq) {
  Logger::smf_app().info("Handle a PDU Session Release SM Context Request");

  // Step 1. get SMF PDU session context. At this stage, pdu_session must be
  // existed
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!find_pdu_session(smreq->req.get_pdu_session_id(), sp)) {
    // error
    Logger::smf_app().warn("PDU session context does not exist!");
    // trigger to send reply to AMF
    smf_app_inst->trigger_http_response(
        http_status_code::NOT_FOUND, smreq->pid,
        N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE);
    return;
  }

  std::string dnn = sp.get()->get_dnn();
  if ((dnn.compare(smreq->req.get_dnn()) != 0) or
      (!(sp.get()->get_snssai() == smreq->req.get_snssai()))) {
    // error
    Logger::smf_n1().warn("DNN/SNSSAI doesn't matched with this session!");
    // trigger to send reply to AMF
    smf_app_inst->trigger_http_response(
        http_status_code::NOT_FOUND, smreq->pid,
        N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE);
    return;
  }

  std::shared_ptr<itti_sbi_release_sm_context_response>
      sm_context_resp_pending =
          std::make_shared<itti_sbi_release_sm_context_response>(
              TASK_SMF_SBI, TASK_SMF_APP, smreq->pid);

  sm_context_resp_pending->res.set_http_code(http_status_code::OK);
  sm_context_resp_pending->res.set_supi(smreq->req.get_supi());
  sm_context_resp_pending->res.set_cause(k5gsmCauseRequestAccepted);
  sm_context_resp_pending->res.set_pdu_session_id(
      smreq->req.get_pdu_session_id());
  sm_context_resp_pending->res.set_snssai(smreq->req.get_snssai());
  sm_context_resp_pending->res.set_dnn(smreq->req.get_dnn());

  auto proc = std::make_shared<session_release_sm_context_procedure>(sp);
  std::shared_ptr<smf_procedure> sproc = proc;
  proc->session_procedure_type =
      session_management_procedures_type_e::DEREGISTRATION_UE_INITIATED;

  insert_procedure(sproc);
  uint16_t http_response_code = http_status_code::NO_CONTENT;

  if (proc->run(smreq, sm_context_resp_pending, shared_from_this()) ==
      smf_procedure_code::ERROR) {
    Logger::smf_app().info("PDU Release SM Context Request procedure failed");

    remove_procedure(sproc.get());
    http_response_code = http_status_code::INTERNAL_SERVER_ERROR;

    // Trigger to send reply to if the procedure failed, otherwise trigger the
    // response when receiving the N4 Deletion Response from UPF
    smf_app_inst->trigger_http_response(
        http_response_code, smreq->pid,
        N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE);
  }
}

//------------------------------------------------------------------------------
void smf_context::release_pdu_session_network_requested(
    const std::shared_ptr<smf_pdu_session>& sp, const scid_t& scid,
    bool an_has_user_plane) {
  // A release is already running (e.g. the UE did not get the Release Command
  // and sends a Service Request): keep it, and do not start a second T3592.
  // The N2 resource release response already sets the status to INACTIVE.
  const auto status = sp->get_pdu_session_status();
  if ((status == pdu_session_status_t::InactivePending) ||
      (status == pdu_session_status_t::Inactive)) {
    Logger::smf_app().info(
        "PDU Session Release already in progress (PDU Session Id %d)",
        sp->get_pdu_session_id());
    return;
  }
  Logger::smf_app().info(
      "Network-requested PDU Session Release (PDU Session Id %d)",
      sp->get_pdu_session_id());

  // N1: PDU Session Release Command. It is not triggered by a UE request, so
  // the PTI is "No procedure transaction identity assigned" (section 6.3.3.2@
  // 3GPP TS 24.501). The response is kept for the retransmissions on T3592
  // expiry.
  auto stored = std::make_shared<itti_sbi_update_sm_context_response>(
      TASK_SMF_APP, TASK_SMF_APP, 0);
  stored->res.set_pdu_session_id(sp->get_pdu_session_id());
  procedure_transaction_id_t pti = {.procedure_transaction_id = 0};
  stored->res.set_pti(pti);
  std::string n1_sm_msg     = {};
  std::string n1_sm_msg_hex = {};
  if (!smf_n1::get_instance().create_n1_pdu_session_release_command(
          stored->res, n1_sm_msg, k5gsmCauseNetworkFailure)) {
    Logger::smf_app().error("Could not create the PDU Session Release Command");
    return;
  }
  conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
  stored->res.set_n1_sm_message(n1_sm_msg_hex);

  auto itti_msg = std::make_shared<itti_nx_trigger_pdu_session_modification>(
      TASK_SMF_APP, TASK_SMF_SBI);
  itti_msg->msg.set_n1_sm_message(n1_sm_msg_hex);
  nlohmann::json json_data = {};
  json_data["n1MessageContainer"]["n1MessageClass"] =
      oai::utils::N1N2_MESSAGE_CLASS;
  json_data["n1MessageContainer"]["n1MessageContent"]["contentId"] =
      oai::utils::N1_SM_CONTENT_ID;

  // N2: PDU Session Resource Release Command Transfer, only if the RAN has
  // the user plane of this session
  if (an_has_user_plane) {
    std::string n2_sm_info     = {};
    std::string n2_sm_info_hex = {};
    oai::ngap::Cause cause     = {};
    cause.set(1, Ngap_Cause_PR_radioNetwork);
    smf_n2::get_instance()
        .create_n2_pdu_session_resource_release_command_transfer(
            cause, n2_sm_info_type_e::PDU_RES_REL_CMD, n2_sm_info);
    conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
    itti_msg->msg.set_n2_sm_information(n2_sm_info_hex);
    json_data["n2InfoContainer"]["n2InformationClass"] =
        oai::utils::N1N2_MESSAGE_CLASS;
    json_data["n2InfoContainer"]["smInfo"]["pduSessionId"] =
        sp->get_pdu_session_id();
    json_data["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapIeType"] =
        "PDU_RES_REL_CMD";
    json_data["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapData"]
             ["contentId"] = N2_SM_CONTENT_ID;
  }
  json_data["pduSessionId"] = sp->get_pdu_session_id();
  itti_msg->msg.set_json_data(json_data);
  itti_msg->msg.set_amf_url(
      sp->get_amf_addr() +
      oai::smf::api::smf_sbi_helper::
          get_amf_comm_ue_context_n1_n2_message_base_uri(get_supi()));

  sp->set_pdu_session_status(pdu_session_status_t::InactivePending);
  sp->set_upCnx_state(upCnx_state_e::UPCNX_STATE_DEACTIVATED);
  sp->set_pending_n11_msg(std::dynamic_pointer_cast<itti_sbi_msg>(stored));
  sp->set_number_retransmission_T3592(0);
  sp->timer_T3592 = itti_inst->timer_setup(
      T3592_TIMER_VALUE_SEC, 0, TASK_SMF_APP, TASK_SMF_APP_TRIGGER_T3592, scid);

  if (itti_inst->send_msg(itti_msg) != RETURNok) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//------------------------------------------------------------------------------
void smf_context::handle_pdu_session_modification_network_requested(
    std::shared_ptr<itti_nx_trigger_pdu_session_modification> itti_msg) {
  Logger::smf_app().info(
      "Handle a PDU Session Modification Request (SMF-Requested)");

  std::string n1_sm_msg      = {};
  std::string n1_sm_msg_hex  = {};
  std::string n2_sm_info     = {};
  std::string n2_sm_info_hex = {};

  // Step 1. get SMF PDU session context. At this stage, pdu_session must be
  // existed
  std::shared_ptr<smf_pdu_session> sp = {};

  if (!find_pdu_session(itti_msg->msg.get_pdu_session_id(), sp)) {
    Logger::smf_app().warn("PDU session context does not exist!");
    return;
  }

  std::vector<pfcp::qfi_t> list_qfis_to_be_updated;
  itti_msg->msg.get_qfis(list_qfis_to_be_updated);

  // add QFI(s), QoS Profile(s), QoS Rules
  sp->get_session_handler()->set_qfis_to_be_updated(list_qfis_to_be_updated);
  for (const auto& flow :
       sp->get_session_handler()->get_qos_flows_context_updated()) {
    itti_msg->msg.add_qos_flow_context_updated(flow);
  }

  // Step 2. prepare information for N1N2MessageTransfer to send to AMF
  Logger::smf_app().debug(
      "Prepare N1N2MessageTransfer message and send to AMF");

  // N1: PDU_SESSION_MODIFICATION_COMMAND
  if (!smf_n1::get_instance().create_n1_pdu_session_modification_command(
          itti_msg->msg, n1_sm_msg, k5gsmCauseUnknown) ||
      n1_sm_msg.empty()) {
    // The AMF can't deliver a transfer with an empty part, so don't send one
    Logger::smf_app().error(
        "Could not build the N1 PDU Session Modification Command for PDU "
        "session %d, no N1N2MessageTransfer is sent",
        itti_msg->msg.get_pdu_session_id());
    return;
  }
  conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
  itti_msg->msg.set_n1_sm_message(n1_sm_msg_hex);

  // N2: PDU Session Resource Modify Response Transfer
  if (!smf_n2::get_instance()
           .create_n2_pdu_session_resource_modify_request_transfer(
               itti_msg->msg, n2_sm_info_type_e::PDU_RES_MOD_REQ, n2_sm_info) ||
      n2_sm_info.empty()) {
    Logger::smf_app().error(
        "Could not build the N2 PDU Session Resource Modify Request Transfer "
        "for PDU session %d, no N1N2MessageTransfer is sent",
        itti_msg->msg.get_pdu_session_id());
    return;
  }

  conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
  itti_msg->msg.set_n2_sm_information(n2_sm_info_hex);

  // Fill N1N2MesasgeTransferRequestData
  // get supi and put into URL
  std::string supi_str    = itti_msg->msg.get_supi();
  std::string api_version = smf_cfg->get_nf(oai::config::AMF_CONFIG_NAME)
                                ->get_sbi()
                                .get_api_version();
  std::string url = sp->get_amf_addr() +
                    oai::smf::api::smf_sbi_helper::
                        get_amf_comm_ue_context_n1_n2_message_base_uri(supi);
  itti_msg->msg.set_amf_url(url);
  Logger::smf_app().debug(
      "N1N2MessageTransfer will be sent to AMF with URL: %s", url.c_str());

  // Fill the json part
  nlohmann::json json_data = {};
  // N1SM
  json_data["n1MessageContainer"]["n1MessageClass"] =
      oai::utils::N1N2_MESSAGE_CLASS;
  json_data["n1MessageContainer"]["n1MessageContent"]["contentId"] =
      oai::utils::N1_SM_CONTENT_ID;  // NAS part
  // N2SM
  json_data["n2InfoContainer"]["n2InformationClass"] =
      oai::utils::N1N2_MESSAGE_CLASS;
  json_data["n2InfoContainer"]["smInfo"]["pduSessionId"] =
      itti_msg->msg.get_pdu_session_id();
  // N2InfoContent (section 6.1.6.2.27@3GPP TS 29.518)
  json_data["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapIeType"] =
      "PDU_RES_MOD_REQ";  // NGAP message type
  json_data["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapData"]
           ["contentId"] = N2_SM_CONTENT_ID;  // NGAP part
  json_data["n2InfoContainer"]["smInfo"]["sNssai"]["sst"] =
      itti_msg->msg.get_snssai().sst;
  json_data["n2InfoContainer"]["smInfo"]["sNssai"]["sd"] =
      itti_msg->msg.get_snssai().sd;
  json_data["pduSessionId"] = itti_msg->msg.get_pdu_session_id();
  itti_msg->msg.set_json_data(json_data);

  // Step 3. Send ITTI message to N11 interface to trigger N1N2MessageTransfer
  // towards AMFs
  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_SBI", itti_msg->get_msg_name());

  int ret = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_ho_path_switch_req(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  std::string n1_sm_msg     = {};
  std::string n1_sm_msg_hex = {};

  // If the PDU session is requested to be switched to a new N3 endpoint
  if (sm_context_request->req.get_to_be_switched()) {
    // PathSwitchRequestTransfer
    std::shared_ptr<PathSwitchRequestTransfer> decoded_msg =
        std::make_shared<PathSwitchRequestTransfer>();
    int decode_status = smf_n2::get_instance().decode_n2_sm_information(
        decoded_msg, n2_sm_information);
    if (decode_status == KEncodeDecodeError) {
      // error, send error to AMF
      Logger::smf_app().warn(
          "Decode N2 SM (Ngap_PathSwitchRequestTransfer) "
          "failed!");
      // trigger to send reply to AMF
      // TODO: to be updated with correct status/cause
      smf_app_inst->trigger_update_context_error_response(
          http_status_code::FORBIDDEN,
          PDU_SESSION_APPLICATION_ERROR_N2_SM_ERROR,
          sm_context_request.get()->pid);
      return false;
    }

    // store AN Tunnel Info + list of accepted QFIs
    pfcp::fteid_t dl_teid = {};

    UpTransportLayerInformation dl_ng_u_up_tnl_information = {};
    decoded_msg->getDlNgUUpTnlInformation(dl_ng_u_up_tnl_information);

    TransportLayerAddress transport_layer_address_ul = {};
    GtpTeid gtp_teid_ul                              = {};
    dl_ng_u_up_tnl_information.get(transport_layer_address_ul, gtp_teid_ul);
    std::optional<struct in_addr> ipv4_addr_opt =
        transport_layer_address_ul.getIpv4Address();
    if (ipv4_addr_opt.has_value()) {
      dl_teid.ipv4_address = ipv4_addr_opt.value();
    }
    gtp_teid_ul.get(dl_teid.teid);
    dl_teid.v4 = 1;  // Only V4 for now
    sm_context_request.get()->req.set_dl_fteid(dl_teid);

    Logger::smf_app().debug(
        "DL GTP F-TEID (AN F-TEID) "
        "0x%" PRIx32 " ",
        dl_teid.teid);
    Logger::smf_app().debug(
        "dL_NGU_UP_TNLInformation (AN IP Addr) %s",
        conv::toString(dl_teid.ipv4_address).c_str());

    // QoS Flow Accepted List
    QosFlowAcceptedList qos_flow_accepted_list = {};
    decoded_msg->getQosFlowAcceptedList(qos_flow_accepted_list);

    std::vector<oai::ngap::QosFlowAcceptedItem> qos_flow_accepted_item_list;
    qos_flow_accepted_list.get(qos_flow_accepted_item_list);
    for (const auto& flow_item : qos_flow_accepted_item_list) {
      QosFlowIdentifier qos_flow_identifier = {};
      flow_item.getQosFlowIdentifier(qos_flow_identifier);
      pfcp::qfi_t qfi((uint8_t) (qos_flow_identifier.get()));

      sm_context_request.get()->req.add_qfi(qfi);
      Logger::smf_app().debug(
          "QoSFlowAcceptedList, QFI % d ",
          (uint8_t) (qos_flow_identifier.get()));
    }

    // TODO: DL NG-U TNL Information Reused
    // TODO: User Plane Security Information
    // TODO: Additional DL QoS Flow per TNL Information
    // TODO: Redundant DL NG-U UP TNL Information
    // TODO: Redundant DL NG-U UP TNL Information Reused
    // TODO: Additional Redundant DL QoS Flow per TNL Information
    // TODO: Used RSN Information
    // TODO: Global RAN Node ID of Secondary NG-RAN Node

    return true;
  }

  // if the PDU session failed to be setup in the target RAN
  // Release this session
  if (sm_context_request->req.get_failed_to_be_switched()) {
    // TODO:
  }

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_ho_preparation_request(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  std::string n2_sm_info     = {};
  std::string n2_sm_info_hex = {};

  sm_context_resp->session_procedure_type =
      session_management_procedures_type_e::N2_HO_PREPARATION_PHASE_STEP1;

  // HandoverRequiredTransfer
  std::shared_ptr<HandoverRequiredTransfer> decoded_msg =
      std::make_shared<HandoverRequiredTransfer>();
  int decode_status = smf_n2::get_instance().decode_n2_sm_information(
      decoded_msg, n2_sm_information);
  if (decode_status == KEncodeDecodeError) {
    // error, send error to AMF
    Logger::smf_app().warn(
        "Decode N2 SM (HandoverRequiredTransfer) "
        "failed!");
    // trigger to send reply to AMF
    // TODO: to be updated with correct status/cause
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N2_SM_ERROR,
        sm_context_request.get()->pid);
    return false;
  }

  if ((decoded_msg->getDirectForwardingPathAvailability()).has_value()) {
    Logger::smf_app().debug(
        "Ngap_HandoverRequiredTransfer, directForwardingPathAvailability");
    // TODO:
  } else {
    Logger::smf_app().debug(
        "Ngap_HandoverRequiredTransfer, In directForwardingPathAvailability");
    // TODO:
  }

  ng_ran_target_id_t ran_target_id = {};
  sm_context_request->req.get_target_id(ran_target_id);

  pdu_session_id_t pdu_session_id =
      sm_context_request->req.get_pdu_session_id();

  // TODO: Check Target ID whether N2 Handover for the indicated PDU Session
  // can be accepted Select UPF (should be done in Procedure)
  if (!check_handover_possibility(ran_target_id, pdu_session_id)) {
    // TODO:
    return false;
  }

  if (!sp->get_session_handler()->has_session_graph()) {
    // Abnormal condition when the PDU Session has no associate graph
    // TODO: Check correct return code/error
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::FORBIDDEN,
        PDU_SESSION_APPLICATION_ERROR_NETWORK_FAILURE, sm_context_request->pid);
    return false;
  }

  std::vector<pfcp::qfi_t> access_qfis =
      sp->get_session_handler()->get_all_qfis();
  for (const auto& qfi : access_qfis) {
    qos_flow_context_updated qcu =
        sp->get_session_handler()->get_qos_flow_context_updated(qfi);
    sm_context_resp->res.add_qos_flow_context_updated(qcu);
  }

  smf_n2::get_instance().create_n2_pdu_session_resource_setup_request_transfer(
      sm_context_resp->res, n2_sm_info_type_e::PDU_RES_SETUP_REQ, n2_sm_info);

  conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
  sm_context_resp->res.set_n2_sm_information(n2_sm_info_hex);

  // Fill the content of SmContextUpdatedData
  nlohmann::json json_data           = {};
  json_data["n2SmInfo"]["contentId"] = N2_SM_CONTENT_ID;
  json_data["n2SmInfoType"]          = "PDU_RES_SETUP_REQ";  // NGAP message
  json_data["hoState"]               = "PREPARING";
  sm_context_resp->res.set_json_data(json_data);
  sm_context_resp->res.set_http_code(http_status_code::OK);

  // Set HOStatus to PREPARING
  sp->set_ho_state(ho_state_e::HO_STATE_PREPARING);

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_ho_preparation_request_ack(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  std::string n2_sm_info     = {};
  std::string n2_sm_info_hex = {};

  sm_context_resp.get()->session_procedure_type =
      session_management_procedures_type_e::N2_HO_PREPARATION_PHASE_STEP2;

  // HandoverRequestAcknowledgeTransfer
  std::shared_ptr<HandoverRequestAcknowledgeTransfer> decoded_msg =
      std::make_shared<HandoverRequestAcknowledgeTransfer>();
  int decode_status = smf_n2::get_instance().decode_n2_sm_information(
      decoded_msg, n2_sm_information);
  if (decode_status == KEncodeDecodeError) {
    // Error, send error to AMF
    Logger::smf_app().warn(
        "Decode N2 SM (HandoverRequestAcknowledgeTransfer) "
        "failed!");
    // Trigger to send reply to AMF
    // TODO: to be updated with correct status/cause
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N2_SM_ERROR,
        sm_context_request.get()->pid);
    return false;
  }

  UpTransportLayerInformation dl_ng_u_up_tnl_information = {};
  decoded_msg->getDlNgUUpTnlInformation(dl_ng_u_up_tnl_information);

  // Store AN Tunnel Info + list of accepted QFIs
  pfcp::fteid_t dl_teid                            = {};
  TransportLayerAddress transport_layer_address_ul = {};
  GtpTeid gtp_teid_ul                              = {};
  dl_ng_u_up_tnl_information.get(transport_layer_address_ul, gtp_teid_ul);
  std::optional<struct in_addr> ipv4_addr_opt =
      transport_layer_address_ul.getIpv4Address();
  if (ipv4_addr_opt.has_value()) {
    dl_teid.ipv4_address = ipv4_addr_opt.value();
  }
  gtp_teid_ul.get(dl_teid.teid);
  dl_teid.v4 = 1;  // Only V4 for now
  dl_teid.v6 = 0;
  sm_context_request.get()->req.set_dl_fteid(dl_teid);

  Logger::smf_app().debug(
      "DL GTP F-TEID (AN F-TEID) "
      "0x%" PRIx32 " ",
      dl_teid.teid);
  Logger::smf_app().debug(
      "uPTransportLayerInformation (AN IP Addr) %s",
      conv::toString(dl_teid.ipv4_address).c_str());

  // QoS Flow Setup Response List (Mandatory)
  QosFlowListWithDataForwarding qos_flow_setup_response_list = {};
  decoded_msg->getQosFlowSetupResponseList(qos_flow_setup_response_list);
  std::vector<QosFlowItemWithDataForwarding> item_list;
  qos_flow_setup_response_list.get(item_list);
  for (const auto& item : item_list) {
    QosFlowIdentifier qos_flow_identifier = {};
    item.getQosFlowIdentifier(qos_flow_identifier);
    pfcp::qfi_t qfi((uint8_t) (qos_flow_identifier.get()));
    sm_context_request.get()->req.add_qfi(qfi);
    Logger::smf_app().debug(
        "QoSFlowPerTNLInformation, AssociatedQosFlowList, QFI %d",
        (uint8_t) (qos_flow_identifier.get()));
  }

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_ho_preparation_request_fail(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  std::string n2_sm_info     = {};
  std::string n2_sm_info_hex = {};

  sm_context_resp.get()->session_procedure_type =
      session_management_procedures_type_e::N2_HO_PREPARATION_PHASE_STEP2;

  // HandoverResourceAllocationUnsuccessfulTransfer
  std::shared_ptr<HandoverResourceAllocationUnsuccessfulTransfer> decoded_msg =
      std::make_shared<HandoverResourceAllocationUnsuccessfulTransfer>();
  int decode_status = smf_n2::get_instance().decode_n2_sm_information(
      decoded_msg, n2_sm_information);
  if (decode_status == KEncodeDecodeError) {
    // error, send error to AMF
    Logger::smf_app().warn(
        "Decode N2 SM (HandoverResourceAllocationUnsuccessfulTransfer) "
        "failed!");
    // trigger to send reply to AMF
    // TODO: to be updated with correct status/cause
    smf_app_inst->trigger_update_context_error_response(
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N2_SM_ERROR,
        sm_context_request->pid);
    return false;
  }

  // decoded_msg->cause
  // set HoState to NONE
  sp.get()->set_ho_state(ho_state_e::HO_STATE_NONE);
  // Release resource ??
  // Create Handover Preparation Unsuccessful Transfer IE
  smf_n2::get_instance().create_n2_handover_preparation_unsuccessful_transfer(
      sm_context_resp->res, n2_sm_info_type_e::HANDOVER_RES_ALLOC_FAIL,
      n2_sm_info);

  conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);

  // Prepare SmContextUpdateError
  oai::_3gpp::model::SmContextUpdateError sm_context   = {};
  oai::_3gpp::model::ExtProblemDetails problem_details = {};
  oai::_3gpp::model::RefToBinaryData refToBinaryData   = {};
  Logger::smf_app().warn("Create SmContextCreateError");
  problem_details.setCause(pdu_session_application_error_e2str.at(
      PDU_SESSION_APPLICATION_ERROR_HANDOVER_RESOURCE_ALLOCATION_FAILURE));
  sm_context.setError(problem_details);
  refToBinaryData.setContentId(N2_SM_CONTENT_ID);
  sm_context.setN2SmInfo(refToBinaryData);
  nlohmann::json json_data = {};
  to_json(json_data, sm_context);
  sm_context_resp.get()->res.set_json_data(json_data);
  sm_context_resp.get()->res.set_json_format("application/problem+json");
  sm_context_resp.get()->res.set_http_code(
      http_status_code::NOT_ACCEPTABLE);  // To be
                                          // verified
  sm_context_resp.get()->res.set_n2_sm_information(n2_sm_info_hex);

  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_ho_execution(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  std::string n2_sm_info     = {};
  std::string n2_sm_info_hex = {};

  sm_context_resp.get()->session_procedure_type =
      session_management_procedures_type_e::N2_HO_EXECUTION_PHASE;

  // SecondaryRatDataUsageReportTransfer
  if (sm_context_request->req.n2_sm_info_is_set()) {
    std::shared_ptr<SecondaryRatDataUsageReportTransfer> decoded_msg =
        std::make_shared<SecondaryRatDataUsageReportTransfer>();
    int decode_status = smf_n2::get_instance().decode_n2_sm_information(
        decoded_msg, n2_sm_information);
    if (decode_status == KEncodeDecodeError) {
      // error, send error to AMF
      Logger::smf_app().warn(
          "Decode N2 SM (SecondaryRatDataUsageReportTransfer) "
          "failed!");
      // trigger to send reply to AMF
      smf_app_inst->trigger_update_context_error_response(
          http_status_code::FORBIDDEN,
          PDU_SESSION_APPLICATION_ERROR_N2_SM_ERROR,
          sm_context_request.get()->pid);
      return false;
    }
    // TODO: process Ngap_SecondaryRATDataUsageReportTransfer
  }
  // Fill the content of SmContextUpdatedData
  nlohmann::json json_data = {};
  json_data["hoState"]     = "COMPLETED";
  sm_context_resp.get()->res.set_json_data(json_data);
  sm_context_resp.get()->res.set_http_code(http_status_code::OK);

  // set HoState to NONE
  sp.get()->set_ho_state(ho_state_e::HO_STATE_COMPLETED);
  return true;
}

//-------------------------------------------------------------------------------------
bool smf_context::handle_ho_cancellation(
    std::string& n2_sm_information,
    std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
    std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf_pdu_session>& sp) {
  sm_context_resp.get()->session_procedure_type =
      session_management_procedures_type_e::N2_HO_CANCELLATION_PHASE;

  // set HoState to CANCELLED
  sp.get()->set_ho_state(ho_state_e::HO_STATE_CANCELLED);
  // TODO: release resources ...
  sp.get()->set_ho_state(ho_state_e::HO_STATE_NONE);
  // Delete targetServingNfId

  return true;
}

//------------------------------------------------------------------------------
void smf_context::get_snssai_key(const snssai_t& snssai, uint32_t& key) {
  key = (snssai.get_sd_int() << 8 | snssai.sst);
}

//------------------------------------------------------------------------------
void smf_context::insert_dnn_subscription(
    const snssai_t& snssai,
    std::shared_ptr<session_management_subscription>& ss) {
  // Get a unique key from S-NSSAI
  uint32_t key = 0;
  get_snssai_key(snssai, key);

  std::unique_lock<std::recursive_mutex> lock(m_context);
  dnn_subscriptions[key] = ss;

  oai::_3gpp::model::Snssai snssai_model = {};
  xgpp_conv::snssai_to_model(snssai, snssai_model);
  Logger::smf_app().info(
      "Inserted DNN Subscription, key: %ld %s", key, snssai_model.to_string(0));
}

//------------------------------------------------------------------------------
void smf_context::insert_dnn_subscription(
    const snssai_t& snssai, const std::string& dnn,
    std::shared_ptr<session_management_subscription>& ss) {
  // Get a unique key from S-NSSAI
  uint32_t key = 0;
  get_snssai_key(snssai, key);

  std::unique_lock<std::recursive_mutex> lock(m_context);
  if (dnn_subscriptions.count(key) > 0) {
    std::shared_ptr<session_management_subscription> old_ss =
        dnn_subscriptions.at(key);
    std::shared_ptr<dnn_configuration_t> dnn_configuration = {};
    ss.get()->find_dnn_configuration(dnn, dnn_configuration);
    if (dnn_configuration != nullptr) {
      old_ss.get()->insert_dnn_configuration(dnn, dnn_configuration);
    }

  } else {
    dnn_subscriptions[key] = ss;
  }

  oai::_3gpp::model::Snssai snssai_model = {};
  xgpp_conv::snssai_to_model(snssai, snssai_model);
  Logger::smf_app().info(
      "Inserted DNN Subscription, key: %ld dnn %s \n %s", key, dnn.c_str(),
      snssai_model.to_string(0));
}

//------------------------------------------------------------------------------
bool smf_context::is_dnn_snssai_subscription_data(
    const std::string& dnn, const snssai_t& snssai) {
  // Get a unique key from S-NSSAI
  uint32_t key = 0;
  get_snssai_key(snssai, key);

  std::unique_lock<std::recursive_mutex> lock(m_context);
  if (dnn_subscriptions.count(key) > 0) {
    std::shared_ptr<session_management_subscription> ss =
        dnn_subscriptions.at(key);
    if (ss.get()->dnn_configuration(dnn))
      return true;
    else
      return false;
  }
  return false;
}

//------------------------------------------------------------------------------
bool smf_context::find_dnn_subscription(
    const snssai_t& snssai,
    std::shared_ptr<session_management_subscription>& ss) {
  // Get a unique key from S-NSSAI
  uint32_t key = 0;
  get_snssai_key(snssai, key);

  oai::_3gpp::model::Snssai snssai_model = {};
  xgpp_conv::snssai_to_model(snssai, snssai_model);

  Logger::smf_app().info(
      "Find a DNN Subscription with key: %ld, map size %ld and \n %s", key,
      dnn_subscriptions.size(), snssai_model.to_string(0));

  std::unique_lock<std::recursive_mutex> lock(m_context);
  if (dnn_subscriptions.count(key) > 0) {
    ss = dnn_subscriptions.at(key);
    return true;
  }

  Logger::smf_app().info(
      "DNN subscription not found: %s", snssai_model.to_string(0));
  return false;
}

//------------------------------------------------------------------------------
bool smf_context::verify_sm_context_request(
    std::shared_ptr<itti_sbi_create_sm_context_request> smreq) {
  // check the validity of the UE request according to the user subscription or
  // local policies
  // TODO: need to be implemented
  return true;
}

//-----------------------------------------------------------------------------
std::string smf_context::get_supi() const {
  return supi;
}

//-----------------------------------------------------------------------------
void smf_context::set_supi(const std::string& s) {
  supi = s;
}

//------------------------------------------------------------------------------
bool smf_context::find_pdu_session(
    const pdu_session_id_t& psi, std::shared_ptr<smf_pdu_session>& sp) const {
  Logger::smf_app().info("Find PDU Session with ID %d", psi);
  std::shared_lock lock(m_pdu_sessions_mutex);
  if (pdu_sessions.count(psi) > 0) {
    sp = pdu_sessions.at(psi);
    if (sp) return true;
  }
  return false;
}

//-----------------------------------------------------------------------------
bool smf_context::find_pdu_session_from_seid(
    uint64_t seid, std::shared_ptr<smf_pdu_session>& sp) {
  std::shared_lock lock(m_pdu_sessions_mutex);
  for (const auto& it : pdu_sessions) {
    if (it.second->seid == seid) {
      sp = it.second;
      return true;
    }
  }

  return false;
}

//------------------------------------------------------------------------------
bool smf_context::add_pdu_session(
    const pdu_session_id_t& psi, const std::shared_ptr<smf_pdu_session>& sp) {
  std::unique_lock lock(
      m_pdu_sessions_mutex,
      std::defer_lock);  // Do not lock it first
  Logger::smf_app().info("Add PDU Session with Id %d", psi);

  if (((uint8_t) psi >= PDU_SESSION_IDENTITY_FIRST) and
      ((uint8_t) psi <= PDU_SESSION_IDENTITY_LAST)) {
    if (pdu_sessions.count(psi) > 0) {
      Logger::smf_app().error(
          "Failed to add PDU Session (Id %d), existed", psi);
      return false;
    } else {
      lock.lock();  // Lock it here
      pdu_sessions.insert(
          std::pair<pdu_session_id_t, std::shared_ptr<smf_pdu_session>>(
              psi, sp));
      Logger::smf_app().debug(
          "PDU Session Id (%d) has been added successfully", psi);
      return true;
    }

  } else {
    Logger::smf_app().error(
        "Failed to add PDU Session (Id %d) failed: invalid Id", psi);
    return false;
  }
}

//------------------------------------------------------------------------------
bool smf_context::remove_pdu_session(const pdu_session_id_t& psi) {
  std::shared_ptr<smf_pdu_session> sp = {};
  {
    std::unique_lock lock(m_pdu_sessions_mutex);
    auto it = pdu_sessions.find(psi);
    if (it == pdu_sessions.end()) {
      Logger::smf_app().debug(
          "Failed to remove PDU Session (Id %d): unknown Id", psi);
      return false;
    }
    sp = it->second;
    pdu_sessions.erase(it);
  }

  // Once the session is out of the context nothing else holds its SM Policy
  // Association, so this is the last chance to terminate it. The colliding
  // INITIAL_REQUEST that smf_app handles this way is the common case, and each
  // one used to leave an association behind at the PCF. Sent outside the lock,
  // because it goes over N7. find_pdu_session() treats a null mapped value as
  // possible, so this does too.
  if (sp) sp->terminate_policy_association();
  Logger::smf_app().debug("PDU Session (Id %d) has been removed", psi);
  return true;
}

//------------------------------------------------------------------------------
size_t smf_context::get_number_pdu_sessions() const {
  std::shared_lock lock(m_pdu_sessions_mutex);
  return pdu_sessions.size();
}

//------------------------------------------------------------------------------
void smf_context::get_pdu_sessions(
    std::map<pdu_session_id_t, std::shared_ptr<smf_pdu_session>>& sessions) {
  std::shared_lock lock(m_pdu_sessions_mutex);
  for (auto it : pdu_sessions) {
    sessions.insert(
        std::pair<pdu_session_id_t, std::shared_ptr<smf_pdu_session>>(
            it.first, it.second));
  }
}

//------------------------------------------------------------------------------
bool smf_context::get_pdu_session_info(
    const scid_t& scid, std::string& supi,
    pdu_session_id_t& pdu_session_id) const {
  Logger::smf_app().debug(
      "Get PDU Session information related to SMF Context ID " SCID_FMT " ",
      scid);
  std::shared_ptr<smf_context_ref> scf = {};

  if (smf_app_inst->is_scid_2_smf_context(scid)) {
    scf = smf_app_inst->scid_2_smf_context(scid);
  } else {
    Logger::smf_app().warn(
        "SM Context associated with this id " SCID_FMT " does not exit!", scid);
    return false;
  }

  std::shared_ptr<smf_pdu_session> sp = {};
  if (!find_pdu_session(scf.get()->pdu_session_id, sp)) {
    if (sp.get() == nullptr) {
      Logger::smf_n1().warn("PDU session context does not exist!");
      return false;
    }
  }

  // Verify if SMF context exist
  std::shared_ptr<smf_context> sc = {};

  if (smf_app_inst->is_supi_2_smf_context(scf.get()->supi)) {
    sc = smf_app_inst->supi_2_smf_context(scf.get()->supi);
  } else {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF context with SUPI %s!", supi);
    return false;
  }

  supi           = scf.get()->supi;
  pdu_session_id = scf.get()->pdu_session_id;
  return true;
}

//------------------------------------------------------------------------------
bool smf_context::get_pdu_session_info(
    const scid_t& scid, std::string& supi,
    std::shared_ptr<smf_pdu_session>& sp) const {
  Logger::smf_app().debug(
      "Get PDU Session information related to SMF Context ID " SCID_FMT " ",
      scid);

  pdu_session_id_t pdu_session_id = {};
  if (!get_pdu_session_info(scid, supi, pdu_session_id)) {
    return false;
  }

  if (!find_pdu_session(pdu_session_id, sp)) {
    Logger::smf_app().warn(
        "Could not retrieve the PDU Session Info with PDU Session ID %d!",
        pdu_session_id);
    return false;
  }

  return true;
}

//------------------------------------------------------------------------------
void smf_context::handle_sm_context_status_change(
    const scid_t& scid, const std::string& status) const {
  Logger::smf_app().debug(
      "Send request to N11 to triger SM Context Status Notification to AMF, "
      "SMF Context ID " SCID_FMT " ",
      scid);
  std::shared_ptr<smf_context_ref> scf = {};

  if (smf_app_inst->is_scid_2_smf_context(scid)) {
    scf = smf_app_inst->scid_2_smf_context(scid);
  } else {
    Logger::smf_app().warn(
        "SM Context associated with this id " SCID_FMT " does not exit!", scid);
    return;
  }

  std::shared_ptr<smf_pdu_session> sp = {};
  if (!find_pdu_session(scf.get()->pdu_session_id, sp)) {
    if (sp.get() == nullptr) {
      Logger::smf_n1().warn("PDU session context does not exist!");
      return;
    }
  }

  // Send request to N11 to trigger the notification
  Logger::smf_app().debug(
      "Send ITTI msg to SMF N11 to trigger the status notification");
  std::shared_ptr<itti_sbi_notify_sm_context_status> itti_msg =
      std::make_shared<itti_sbi_notify_sm_context_status>(
          TASK_SMF_APP, TASK_SMF_SBI);
  itti_msg->scid              = scid;
  itti_msg->sm_context_status = status;
  itti_msg->amf_status_uri    = sp->get_amf_status_uri();

  int ret = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//------------------------------------------------------------------------------
void smf_context::trigger_pdu_session_release(
    const scid_t& scid, const uint8_t& http_version) const {
  event_sub.ee_pdu_session_release(scid, http_version);
}

//------------------------------------------------------------------------------
void smf_context::handle_ee_pdu_session_release(
    const scid_t& scid, const uint8_t& http_version) const {
  Logger::smf_app().debug(
      "Send request to N11 to triger PDU Session Release Notification, "
      "SMF Context ID " SCID_FMT " ",
      scid);

  std::string supi                = {};
  pdu_session_id_t pdu_session_id = {};
  if (!get_pdu_session_info(scid, supi, pdu_session_id)) {
    Logger::smf_app().debug(
        "Could not retrieve info with "
        "SMF Context ID " SCID_FMT " ",
        scid);
    return;
  }

  std::vector<std::shared_ptr<smf_subscription>> subscriptions = {};
  smf_app_inst->get_ee_subscriptions(
      smf_event_t::SMF_EVENT_PDU_SES_REL, subscriptions);

  if (subscriptions.size() > 0) {
    // Send request to N11 to trigger the notification to the subscribed event
    Logger::smf_app().debug(
        "Send ITTI msg to SMF N11 to trigger the event notification");
    std::shared_ptr<itti_sbi_notify_subscribed_event> itti_msg =
        std::make_shared<itti_sbi_notify_subscribed_event>(
            TASK_SMF_APP, TASK_SMF_SBI);

    for (auto i : subscriptions) {
      event_notification ev_notif = {};
      ev_notif.set_supi(supi);
      ev_notif.set_pdu_session_id(pdu_session_id);
      ev_notif.set_smf_event(smf_event_t::SMF_EVENT_PDU_SES_REL);
      ev_notif.set_notif_uri(i.get()->notif_uri);
      ev_notif.set_notif_id(i.get()->notif_id);
      // custom json e.g., for FlexCN
      // nlohmann::json cj = {};
      // cj["ue_ipv4_addr"]  = "12.1.1.2";
      // cj[""]
      itti_msg->event_notifs.push_back(ev_notif);
    }

    itti_msg->http_version = http_version;

    int ret = itti_inst->send_msg(itti_msg);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_SBI",
          itti_msg->get_msg_name());
    }
  } else {
    Logger::smf_app().debug("No subscription available for this event");
  }
}

//------------------------------------------------------------------------------
void smf_context::trigger_ddds(
    const scid_t& scid, const uint8_t& http_version) const {
  event_sub.ee_ddds(scid, http_version);
}

//------------------------------------------------------------------------------
void smf_context::handle_ddds(
    const scid_t& scid, const uint8_t& http_version) const {
  Logger::smf_app().debug(
      "Send request to N11 to triger FlexCN, "
      "SMF Context ID " SCID_FMT " ",
      scid);

  std::string supi                = {};
  pdu_session_id_t pdu_session_id = {};
  if (!get_pdu_session_info(scid, supi, pdu_session_id)) {
    Logger::smf_app().debug(
        "Could not retrieve info with "
        "SMF Context ID " SCID_FMT " ",
        scid);
    return;
  }

  std::vector<std::shared_ptr<smf_subscription>> subscriptions = {};
  smf_app_inst->get_ee_subscriptions(
      smf_event_t::SMF_EVENT_DDDS, subscriptions);

  if (subscriptions.size() > 0) {
    // Send request to N11 to trigger the notification to the subscribed event
    Logger::smf_app().debug(
        "Send ITTI msg to SMF N11 to trigger the event notification");
    std::shared_ptr<itti_sbi_notify_subscribed_event> itti_msg =
        std::make_shared<itti_sbi_notify_subscribed_event>(
            TASK_SMF_APP, TASK_SMF_SBI);

    for (auto i : subscriptions) {
      event_notification ev_notif = {};
      ev_notif.set_supi(supi);  // SUPI
      // ev_notif.set_pdu_session_id(pdu_session_id);  // PDU session ID
      ev_notif.set_smf_event(smf_event_t::SMF_EVENT_DDDS);
      ev_notif.set_notif_uri(i.get()->notif_uri);
      ev_notif.set_notif_id(i.get()->notif_id);
      // timestamp
      std::time_t time_epoch_ntp = std::time(nullptr);
      uint64_t tv_ntp            = time_epoch_ntp + SECONDS_SINCE_FIRST_EPOCH;
      ev_notif.set_timestamp(std::to_string(tv_ntp));

      // DDDS Status
      // TODO: where to get this information in SMF???
      oai::_3gpp::model::DddStatus ddds = oai::_3gpp::model::DddStatus();
      ev_notif.set_Ddds(ddds);
      itti_msg->event_notifs.push_back(ev_notif);
    }

    itti_msg->http_version = http_version;

    int ret = itti_inst->send_msg(itti_msg);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_SBI",
          itti_msg->get_msg_name());
    }
  } else {
    Logger::smf_app().debug("No subscription available for this event");
  }
}

//------------------------------------------------------------------------------
void smf_context::handle_ue_ip_change(
    const scid_t& scid, const uint8_t& http_version) const {
  Logger::smf_app().debug(
      "Send request to N11 to triger FlexCN, "
      "SMF Context ID " SCID_FMT " ",
      scid);

  std::string supi = {};
  // get smf_pdu_session
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!get_pdu_session_info(scid, supi, sp)) {
    Logger::smf_app().debug(
        "Could not retrieve info with "
        "SMF Context ID " SCID_FMT " ",
        scid);
    return;
  }

  Logger::smf_app().debug(
      "Send request to N11 to triger FlexCN (Event "
      "Exposure), SUPI %s , PDU Session ID %u, HTTP version %u",
      supi, sp->get_pdu_session_id(), http_version);

  std::vector<std::shared_ptr<smf_subscription>> subscriptions = {};
  smf_app_inst->get_ee_subscriptions(
      smf_event_t::SMF_EVENT_UE_IP_CH, subscriptions);

  if (subscriptions.size() > 0) {
    // Send request to N11 to trigger the notification to the subscribed event
    Logger::smf_app().debug(
        "Send ITTI msg to SMF N11 to trigger the event notification");
    std::shared_ptr<itti_sbi_notify_subscribed_event> itti_msg =
        std::make_shared<itti_sbi_notify_subscribed_event>(
            TASK_SMF_APP, TASK_SMF_SBI);

    for (auto i : subscriptions) {
      event_notification ev_notif = {};
      ev_notif.set_supi(supi);                                // SUPI
      ev_notif.set_pdu_session_id(sp->get_pdu_session_id());  // PDU session ID
      ev_notif.set_smf_event(smf_event_t::SMF_EVENT_UE_IP_CH);
      ev_notif.set_notif_uri(i.get()->notif_uri);
      ev_notif.set_notif_id(i.get()->notif_id);
      // timestamp
      std::time_t time_epoch_ntp = std::time(nullptr);
      uint64_t tv_ntp            = time_epoch_ntp + SECONDS_SINCE_FIRST_EPOCH;
      ev_notif.set_timestamp(std::to_string(tv_ntp));

      // New UE IPv4
      if (sp->ipv4) {
        ev_notif.set_ad_ipv4_addr(conv::toString(sp->ipv4_address));
      }
      // New UE IPv6 Prefix
      if (sp->ipv6) {
        char str_addr6[INET6_ADDRSTRLEN];
        if (inet_ntop(
                AF_INET6, &sp->ipv6_address, str_addr6, sizeof(str_addr6))) {
          // TODO
          // ev_notif.set_ad_ipv6_prefix(conv::toString(sp->ipv4_address));
        }
      }

      // TODO: Release UE IP address/prefix as "reIpv4Addr", "reIpv6Prefix"

      itti_msg->event_notifs.push_back(ev_notif);
    }

    itti_msg->http_version = http_version;

    int ret = itti_inst->send_msg(itti_msg);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_SBI",
          itti_msg->get_msg_name());
    }
  } else {
    Logger::smf_app().debug("No subscription available for this event");
  }
}

//------------------------------------------------------------------------------
void smf_context::trigger_ue_ip_change(
    const scid_t& scid, const uint8_t& http_version) const {
  event_sub.ee_ue_ip_change(scid, http_version);
}

//------------------------------------------------------------------------------
void smf_context::handle_qos_monitoring(
    const seid_t& seid,
    const oai::_3gpp::model::SmfEventNotification& ev_notif_model,
    const uint8_t& http_version) const {
  Logger::smf_app().debug(
      "Send request to N11 to trigger QoS Monitoring (Usage Report) Event, "
      "SMF Context-related SEID  " SEID_FMT,
      seid);

  // Get the smf context
  std::shared_ptr<smf_context> pc = {};
  if (!smf_app_inst->seid_2_smf_context(seid, pc)) {
    Logger::smf_app().warn(
        "Context associated with this SEID " SEID_FMT " does not exit!", seid);
    return;
  }

  std::string supi                                             = pc.get()->supi;
  std::vector<std::shared_ptr<smf_subscription>> subscriptions = {};
  smf_app_inst->get_ee_subscriptions(
      smf_event_t::SMF_EVENT_QOS_MON, subscriptions);

  if (subscriptions.size() > 0) {
    // Send request to N11 to trigger the notification to the subscribed event
    Logger::smf_app().debug(
        "Send ITTI msg to SMF N11 to trigger the event notification");
    std::shared_ptr<itti_sbi_notify_subscribed_event> itti_msg =
        std::make_shared<itti_sbi_notify_subscribed_event>(
            TASK_SMF_APP, TASK_SMF_SBI);

    for (auto i : subscriptions) {
      event_notification ev_notif = {};
      ev_notif.set_supi(supi);
      ev_notif.set_smf_event(smf_event_t::SMF_EVENT_QOS_MON);
      ev_notif.set_notif_uri(i.get()->notif_uri);
      ev_notif.set_notif_id(i.get()->notif_id);
      // timestamp
      std::time_t time_epoch_ntp = std::time(nullptr);
      uint64_t tv_ntp            = time_epoch_ntp + SECONDS_SINCE_FIRST_EPOCH;
      ev_notif.set_timestamp(std::to_string(tv_ntp));

      // Custom json for Usage Report
      nlohmann::json cj = {};
      to_json(cj, ev_notif_model);

      ev_notif.set_custom_info(cj);
      itti_msg->event_notifs.push_back(ev_notif);
    }

    itti_msg->http_version = http_version;

    int ret = itti_inst->send_msg(itti_msg);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_SBI",
          itti_msg->get_msg_name());
    }
  } else {
    Logger::smf_app().debug("No subscription available for this event");
  }
}

//------------------------------------------------------------------------------
void smf_context::trigger_qos_monitoring(
    const seid_t& seid,
    const oai::_3gpp::model::SmfEventNotification& ev_notif_model,
    const uint8_t& http_version) const {
  event_sub.ee_qos_monitoring(seid, ev_notif_model, http_version);
}

//------------------------------------------------------------------------------
void smf_context::handle_flexcn_event(
    const scid_t& scid, const uint8_t& http_version) const {
  Logger::smf_app().debug(
      "Send request to N11 to triger FlexCN, "
      "SMF Context ID " SCID_FMT " ",
      scid);

  std::string supi = {};
  // get smf_pdu_session
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!get_pdu_session_info(scid, supi, sp)) {
    Logger::smf_app().debug(
        "Could not retrieve info with "
        "SMF Context ID " SCID_FMT " ",
        scid);
    return;
  }

  // Get SMF Context
  std::shared_ptr<smf_context> sc = {};
  if (smf_app_inst->is_supi_2_smf_context(supi)) {
    sc = smf_app_inst->supi_2_smf_context(supi);
  } else {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF context with SUPI %s!", supi);
    return;
  }

  Logger::smf_app().debug(
      "Send request to N11 to triger FlexCN (Event "
      "Exposure), SUPI %s, PDU Session ID %u, HTTP version  %u",
      supi, sp->get_pdu_session_id(), http_version);

  std::vector<std::shared_ptr<smf_subscription>> subscriptions = {};
  smf_app_inst->get_ee_subscriptions(
      smf_event_t::SMF_EVENT_FLEXCN, subscriptions);

  if (subscriptions.size() > 0) {
    // Send request to N11 to trigger the notification to the subscribed event
    Logger::smf_app().debug(
        "Send ITTI msg to SMF N11 to trigger the event notification");
    std::shared_ptr<itti_sbi_notify_subscribed_event> itti_msg =
        std::make_shared<itti_sbi_notify_subscribed_event>(
            TASK_SMF_APP, TASK_SMF_SBI);

    for (auto i : subscriptions) {
      event_notification ev_notif = {};
      ev_notif.set_supi(supi);                                // SUPI
      ev_notif.set_pdu_session_id(sp->get_pdu_session_id());  // PDU session ID
      ev_notif.set_smf_event(smf_event_t::SMF_EVENT_FLEXCN);
      ev_notif.set_notif_uri(i.get()->notif_uri);
      ev_notif.set_notif_id(i.get()->notif_id);
      // timestamp
      std::time_t time_epoch_ntp = std::time(nullptr);
      uint64_t tv_ntp            = time_epoch_ntp + SECONDS_SINCE_FIRST_EPOCH;
      ev_notif.set_timestamp(std::to_string(tv_ntp));

      // custom json e.g., for FlexCN
      nlohmann::json cj = {};
      // PLMN
      plmn_t _plmn = {};
      sc->get_plmn(_plmn);
      cj["plmn"]["mcc"] = _plmn.mcc;
      cj["plmn"]["mnc"] = _plmn.mnc;
      // UE IPv4
      if (sp->ipv4) {
        cj["ue_ipv4_addr"] = conv::toString(sp->ipv4_address);
      }
      // UE IPv6
      if (sp->ipv6) {
        char str_addr6[INET6_ADDRSTRLEN];
        if (inet_ntop(
                AF_INET6, &sp->ipv6_address, str_addr6, sizeof(str_addr6))) {
          cj["ue_ipv6_prefix"] = str_addr6;
        }
      }
      cj["pdu_session_type"] =
          sp->pdu_session_type.to_string();  // PDU Session Type
      // NSSAI
      cj["snssai"]["sst"] = sp->get_snssai().sst;
      cj["snssai"]["sd"]  = sp->get_snssai().sd;
      cj["dnn"]           = sp->get_dnn();       // DNN
      cj["amf_addr"]      = sp->get_amf_addr();  // Serving AMF addr

      cj["qos_flow"] = sp->get_session_handler()->create_qos_flows_json();

      ev_notif.set_custom_info(cj);
      itti_msg->event_notifs.push_back(ev_notif);
    }

    itti_msg->http_version = http_version;

    int ret = itti_inst->send_msg(itti_msg);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_SBI",
          itti_msg->get_msg_name());
    }
  } else {
    Logger::smf_app().debug("No subscription available for this event");
  }
}

//------------------------------------------------------------------------------
void smf_context::trigger_flexcn_event(
    const scid_t& scid, const uint8_t& http_version) const {
  event_sub.ee_flexcn(scid, http_version);
}

//------------------------------------------------------------------------------
void smf_context::handle_pdusesest(
    const scid_t& scid, const uint8_t& http_version) const {
  Logger::smf_app().debug(
      "Send request to N11 to triger pdusesest, "
      "SMF Context ID " SCID_FMT " ",
      scid);

  std::string supi = {};
  // get smf_pdu_session
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!get_pdu_session_info(scid, supi, sp)) {
    Logger::smf_app().debug(
        "Could not retrieve info with "
        "SMF Context ID " SCID_FMT " ",
        scid);
    return;
  }

  Logger::smf_app().debug(
      "Send request to N11 to triger PDU_SES_EST (Event "
      "Exposure), SUPI %s, PDU Session ID %u, HTTP version %u",
      supi, sp->get_pdu_session_id(), http_version);

  std::vector<std::shared_ptr<smf_subscription>> subscriptions = {};
  smf_app_inst->get_ee_subscriptions(
      smf_event_t::SMF_EVENT_PDUSESEST, subscriptions);

  if (subscriptions.size() > 0) {
    // Send request to N11 to trigger the notification to the subscribed event
    Logger::smf_app().debug(
        "Send ITTI msg to SMF N11 to trigger the event notification");
    std::shared_ptr<itti_sbi_notify_subscribed_event> itti_msg =
        std::make_shared<itti_sbi_notify_subscribed_event>(
            TASK_SMF_APP, TASK_SMF_SBI);

    for (auto i : subscriptions) {
      event_notification ev_notif = {};
      ev_notif.set_supi(supi);                                // SUPI
      ev_notif.set_pdu_session_id(sp->get_pdu_session_id());  // PDU session ID
      ev_notif.set_smf_event(smf_event_t::SMF_EVENT_PDUSESEST);
      ev_notif.set_notif_uri(i.get()->notif_uri);
      ev_notif.set_notif_id(i.get()->notif_id);
      // timestamp
      std::time_t time_epoch_ntp = std::time(nullptr);
      uint64_t tv_ntp            = time_epoch_ntp + SECONDS_SINCE_FIRST_EPOCH;
      ev_notif.set_timestamp(std::to_string(tv_ntp));

      //  UE IPv4
      if (sp->ipv4) {
        ev_notif.set_ad_ipv4_addr(conv::toString(sp->ipv4_address));
      }
      //  UE IPv6 Prefix
      if (sp->ipv6) {
        char str_addr6[INET6_ADDRSTRLEN];
        if (inet_ntop(
                AF_INET6, &sp->ipv6_address, str_addr6, sizeof(str_addr6))) {
          // TODO
          // ev_notif.set_ad_ipv6_prefix(conv::toString(sp->ipv4_address));
        }
      }
      ev_notif.set_pdu_session_type(
          sp->pdu_session_type.to_string());  // PDU Session Type
      ev_notif.set_sst(sp->get_snssai().sst);
      ev_notif.set_sd(sp->get_snssai().sd);
      ev_notif.set_dnn(sp->get_dnn());

      itti_msg->event_notifs.push_back(ev_notif);
    }

    itti_msg->http_version = http_version;

    int ret = itti_inst->send_msg(itti_msg);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_SBI",
          itti_msg->get_msg_name());
    }
  } else {
    Logger::smf_app().debug("No subscription available for this event");
  }
}

//------------------------------------------------------------------------------
void smf_context::trigger_pdusesest(
    const scid_t& scid, const uint8_t& http_version) const {
  event_sub.ee_pdusesest(scid, http_version);
}

//------------------------------------------------------------------------------
void smf_context::trigger_plmn_change(
    const scid_t& scid, const uint8_t& http_version) const {
  event_sub.ee_plmn_change(scid, http_version);
}

//------------------------------------------------------------------------------
void smf_context::handle_plmn_change(
    const scid_t& scid, const uint8_t& http_version) const {
  Logger::smf_app().debug(
      "Send request to N11 to triger FlexCN, "
      "SMF Context ID " SCID_FMT " ",
      scid);

  std::string supi                = {};
  pdu_session_id_t pdu_session_id = {};
  if (!get_pdu_session_info(scid, supi, pdu_session_id)) {
    Logger::smf_app().debug(
        "Could not retrieve info with "
        "SMF Context ID " SCID_FMT " ",
        scid);
    return;
  }

  // Get SMF Context
  std::shared_ptr<smf_context> sc = {};
  if (smf_app_inst->is_supi_2_smf_context(supi)) {
    sc = smf_app_inst->supi_2_smf_context(supi);
  } else {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF context with SUPI %s!", supi);
    return;
  }

  std::vector<std::shared_ptr<smf_subscription>> subscriptions = {};
  smf_app_inst->get_ee_subscriptions(
      smf_event_t::SMF_EVENT_FLEXCN, subscriptions);

  if (subscriptions.size() > 0) {
    // Send request to N11 to trigger the notification to the subscribed event
    Logger::smf_app().debug(
        "Send ITTI msg to SMF N11 to trigger the event notification");
    std::shared_ptr<itti_sbi_notify_subscribed_event> itti_msg =
        std::make_shared<itti_sbi_notify_subscribed_event>(
            TASK_SMF_APP, TASK_SMF_SBI);

    for (auto i : subscriptions) {
      event_notification ev_notif = {};
      ev_notif.set_supi(supi);  // SUPI
      // ev_notif.set_pdu_session_id(pdu_session_id);  // PDU session ID
      ev_notif.set_smf_event(smf_event_t::SMF_EVENT_PLMN_CH);
      ev_notif.set_notif_uri(i.get()->notif_uri);
      ev_notif.set_notif_id(i.get()->notif_id);
      // timestamp
      std::time_t time_epoch_ntp = std::time(nullptr);
      uint64_t tv_ntp            = time_epoch_ntp + SECONDS_SINCE_FIRST_EPOCH;
      ev_notif.set_timestamp(std::to_string(tv_ntp));

      // PLMN
      plmn_t _plmn = {};
      sc->get_plmn(_plmn);
      oai::_3gpp::model::PlmnId plmnid;
      plmnid.setMcc(_plmn.mcc);
      plmnid.setMnc(_plmn.mnc);
      ev_notif.set_PlmnId(plmnid);
      itti_msg->event_notifs.push_back(ev_notif);
    }

    itti_msg->http_version = http_version;

    int ret = itti_inst->send_msg(itti_msg);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_SBI",
          itti_msg->get_msg_name());
    }
  } else {
    Logger::smf_app().debug("No subscription available for this event");
  }
}

//------------------------------------------------------------------------------
void smf_context::update_qos_info(
    std::shared_ptr<smf_pdu_session>& sp,
    ::oai::app::smf::pdu_session_update_sm_context_response& res,
    const std::shared_ptr<Nas5gsmMessage>& nas_message) {
  // Process QoS rules and Qos Flow descriptions
  // verify message type

  // Message Type
  uint8_t message_type = nas_message->GetHeader().GetMessageType();
  if (message_type != kPduSessionModificationRequest) {
    return;
  }

  std::optional<oai::nas::QosRules> qos_rule_opt = std::nullopt;
  (std::dynamic_pointer_cast<oai::nas::PduSessionModificationRequest>(
       nas_message))
      ->GetRequestedQosRules(qos_rule_opt);

  uint16_t length_of_rule_ie = {};
  if (qos_rule_opt.has_value()) {
    length_of_rule_ie = qos_rule_opt.value().GetLengthIndicator();
  }

  std::vector<QosRule> qos_rules;
  if (qos_rule_opt.has_value()) {
    qos_rule_opt.value().Get(qos_rules);
  }

  int i              = 0;
  int length_of_rule = 0;
  while (length_of_rule_ie > 0) {
    oai::nas::QosRule qos_rules_ie = {};
    if (qos_rules.size() < i) break;
    qos_rules_ie = qos_rules[i];

    length_of_rule = qos_rules_ie.GetIeLength();

    // If UE requested a new GBR flow
    if ((qos_rules_ie.GetRuleOperationCode() ==
         oai::nas::kQosRuleRuleOperationCodeCreateNewQosRule) and
        (qos_rules_ie.GetSegregation() ==
         oai::nas::kQosRuleSegregationRequested)) {
      // Add a new QoS Flow

      std::optional<oai::nas::QosFlowDescriptions> qos_flow_descriptions_opt =
          std::nullopt;
      (std::dynamic_pointer_cast<PduSessionModificationRequest>(nas_message))
          ->GetRequestedQosFlowDescriptions(qos_flow_descriptions_opt);

      uint8_t number_of_flow_descriptions = {0};
      std::vector<QosFlowDescription> qos_flow_descriptions;
      if (qos_flow_descriptions_opt.has_value()) {
        qos_flow_descriptions_opt.value().Get(qos_flow_descriptions);
      }

      if (qos_flow_descriptions_opt.has_value()) {
        number_of_flow_descriptions = qos_flow_descriptions.size();
      }

      // Only one flow description for new requested QoS Flow
      for (int j = 0; j < qos_flow_descriptions.size(); j++) {
        if (qos_flow_descriptions[j].GetQfi() ==
            NO_QOS_FLOW_IDENTIFIER_ASSIGNED) {
          qos_flow_context_updated qcu =
              sp->get_session_handler()->create_new_qos_rule(
                  qos_rules_ie, qos_flow_descriptions[j]);
          res.add_qos_flow_context_updated(qcu);
          break;
        }
      }
    } else if (
        qos_rules_ie.GetRuleOperationCode() ==
        oai::nas::
            kQosFlowDescriptionRuleOperationCodeDeleteExistingQosFlowDescription) {
      // TODO
      Logger::smf_app().warn(
          "Delete existing QRI %d requested but is not implemented yet",
          qos_rules_ie.GetQosRuleId());
    } else {  // update existing QRI
      Logger::smf_app().debug(
          "Update existing QRI %d", qos_rules_ie.GetQosRuleId());

      std::optional<uint8_t> qfi_qos_rule = qos_rules_ie.GetQfi();
      if (qfi_qos_rule.has_value()) {
        if (sp->get_session_handler()->qfi_exists(qfi_qos_rule.value())) {
          qos_flow_context_updated qcu =
              sp->get_session_handler()->update_qos_rule(qos_rules_ie);
          res.add_qos_flow_context_updated(qcu);
        }
      }
    }
    length_of_rule_ie -= length_of_rule;
    i++;
  }
}

//------------------------------------------------------------------------------
std::string smf_context::get_amf_addr_from_amf_status_uri(
    const std::string& status_uri) {
  std::vector<std::string> split_result;
  std::string amf_addr_str = smf_cfg->get_nf(oai::config::AMF_CONFIG_NAME)
                                 ->get_sbi()
                                 .get_url(smf_cfg->enable_tls());

  boost::split(split_result, status_uri, boost::is_any_of("/"));
  if (split_result.size() >= 3) {
    std::string full_addr = split_result[2];
    // Check if the AMF addr is valid
    std::size_t found_port = full_addr.find(":");

    std::string addr = {};  // Addr without port
    if (found_port != std::string::npos) {
      addr = full_addr.substr(0, found_port);
    } else {
      addr = full_addr;
    }

    std::string ip_addr = {};
    uint32_t port       = {0};
    uint8_t addr_type   = {0};

    if (!oai::utils::fqdn::resolve(addr, ip_addr, port, addr_type)) {
      Logger::smf_app().warn(
          "Bad IPv4 for AMF  %s: cannot resolve the hostname!", addr.c_str());
      ip_addr = addr;
    }

    struct in_addr amf_ipv4_addr;
    if (inet_pton(AF_INET, trim(ip_addr).c_str(), &amf_ipv4_addr) == 0) {
      Logger::smf_api_server().warn("Bad IPv4 for AMF");
    } else {
      if (smf_cfg->enable_tls())
        amf_addr_str = "https://" + full_addr;
      else
        amf_addr_str = "http://" + full_addr;
      ;
      Logger::smf_api_server().debug("AMF IP Addr %s", amf_addr_str.c_str());
    }
  }
  return amf_addr_str;
}

//------------------------------------------------------------------------------
void smf_context::set_target_amf(const std::string& amf) {
  target_amf = amf;
}

//------------------------------------------------------------------------------
void smf_context::get_target_amf(std::string& amf) const {
  amf = target_amf;
}

//------------------------------------------------------------------------------
std::string smf_context::get_target_amf() const {
  return target_amf;
}

//------------------------------------------------------------------------------
void smf_context::set_plmn(const plmn_t& plmn) {
  this->plmn = plmn;
}

//------------------------------------------------------------------------------
void smf_context::get_plmn(plmn_t& plmn) const {
  plmn = this->plmn;
}

//------------------------------------------------------------------------------
bool smf_context::check_handover_possibility(
    const ng_ran_target_id_t& ran_target_id,
    const pdu_session_id_t& pdu_session_id) const {
  // TODO:
  return true;
}

//------------------------------------------------------------------------------
void smf_context::send_pdu_session_establishment_response_reject(
    const std::shared_ptr<itti_sbi_create_sm_context_request>& smreq,
    uint8_t cause, pdu_session_application_error_e application_error,
    uint16_t http_status) {
  std::string n1_sm_message = {};
  std::string n1_sm_msg_hex = {};

  if (smf_n1::get_instance().create_n1_pdu_session_establishment_reject(
          smreq->req, n1_sm_message, cause)) {
    conv::convert_string_2_hex(n1_sm_message, n1_sm_msg_hex);
    // trigger to send reply to AMF
    smf_app_inst->trigger_create_context_error_response(
        http_status, application_error, n1_sm_msg_hex, smreq->pid);
  } else {
    smf_app_inst->trigger_http_response(
        http_status_code::INTERNAL_SERVER_ERROR, smreq->pid,
        N11_SESSION_CREATE_SM_CONTEXT_RESPONSE);
  }

  // TODO this may be a good point to unsubscribe from UDM/PCF
}

//------------------------------------------------------------------------------
void smf_context::send_pdu_session_create_response(
    const std::shared_ptr<itti_sbi_create_sm_context_response>& resp,
    const std::shared_ptr<smf_pdu_session>& sps) {
  // fill content for N1N2MessageTransfer (including N1, N2 SM)
  // Create N1 SM container & N2 SM Information
  std::string n1_sm_msg      = {};
  std::string n1_sm_msg_hex  = {};
  std::string n2_sm_info     = {};
  std::string n2_sm_info_hex = {};
  std::string callback_uri   = {};
  uint8_t cause_n1           = {k5gsmCauseUnknown};

  if (resp->res.get_cause() != k5gsmCauseRequestAccepted) {
    // PDU Session Establishment Reject
    Logger::smf_app().debug(
        "Prepare a PDU Session Establishment Reject message and send to UE");
    cause_n1 = k5gsmCauseNetworkFailure;
    // TODO: Support IPv4 only for now
    if (resp->res.get_pdu_session_type() == PDU_SESSION_TYPE_E_IPV6) {
      resp->res.set_pdu_session_type(PDU_SESSION_TYPE_E_IPV4);
      cause_n1 = k5gsmCausePduSessionTypeIpv4OnlyAllowed;
    }

    smf_n1::get_instance().create_n1_pdu_session_establishment_reject(
        resp->res, n1_sm_msg, cause_n1);
    conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
    resp->res.set_n1_sm_message(n1_sm_msg_hex);

  } else {  // PDU Session Establishment Accept
    Logger::smf_app().debug(
        "Prepare a PDU Session Establishment Accept message and send to UE");

    // TODO: Support IPv4 only for now
    if (resp->res.get_pdu_session_type() == PDU_SESSION_TYPE_E_IPV6) {
      resp->res.set_pdu_session_type(PDU_SESSION_TYPE_E_IPV4);
      cause_n1 = k5gsmCausePduSessionTypeIpv4OnlyAllowed;
    }

    // An IPv4v6 request served with IPv4: the Accept (and N2) carry the
    // selected type, with cause #50 when the DNN or the subscription is
    // limited to IPv4 only (TS 24.501 6.4.1.3)
    if ((resp->res.get_pdu_session_type() == PDU_SESSION_TYPE_E_IPV4V6) &&
        (sps->pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_IPV4)) {
      resp->res.set_pdu_session_type(PDU_SESSION_TYPE_E_IPV4);
      std::shared_ptr<session_management_subscription> ss = {};
      std::shared_ptr<dnn_configuration_t> sdc            = {};
      if (find_dnn_subscription(sps->get_snssai(), ss))
        ss->find_dnn_configuration(sps->get_dnn(), sdc);
      if (is_ipv4_only(sps->get_dnn(), sdc))
        cause_n1 = k5gsmCausePduSessionTypeIpv4OnlyAllowed;
    }

    smf_n1::get_instance().create_n1_pdu_session_establishment_accept(
        resp->res, n1_sm_msg, cause_n1);
    conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
    resp->res.set_n1_sm_message(n1_sm_msg_hex);
    // N2 SM Information (Step 11, section 4.3.2.2.1 @ 3GPP TS 23.502):
    // PDUSessionRessourceSetupRequestTransfer IE
    smf_n2::get_instance()
        .create_n2_pdu_session_resource_setup_request_transfer(
            resp->res, n2_sm_info_type_e::PDU_RES_SETUP_REQ, n2_sm_info);

    conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
    resp->res.set_n2_sm_information(n2_sm_info_hex);
  }

  // Fill N1N2MesasgeTransferRequestData
  // get SUPI and put into URL
  std::string supi = resp->res.get_supi();
  std::string url  = sps->get_amf_addr() +
                    oai::smf::api::smf_sbi_helper::
                        get_amf_comm_ue_context_n1_n2_message_base_uri(supi);
  resp->res.set_amf_url(url);
  Logger::smf_app().debug(
      "N1N2MessageTransfer will be sent to AMF with URL: %s", url.c_str());

  // HTTP version
  resp->http_version = smf_cfg->http_version;

  // Fill the json part
  nlohmann::json json_data = {};
  // N1SM
  json_data["n1MessageContainer"]["n1MessageClass"] =
      oai::utils::N1N2_MESSAGE_CLASS;
  json_data["n1MessageContainer"]["n1MessageContent"]["contentId"] =
      oai::utils::N1_SM_CONTENT_ID;  // NAS part
  // N2SM
  if (resp->res.get_cause() == k5gsmCauseRequestAccepted) {
    json_data["n2InfoContainer"]["n2InformationClass"] =
        oai::utils::N1N2_MESSAGE_CLASS;
    json_data["n2InfoContainer"]["smInfo"]["pduSessionId"] =
        resp->res.get_pdu_session_id();
    // N2InfoContent (section 6.1.6.2.27@3GPP TS 29.518)
    json_data["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapIeType"] =
        "PDU_RES_SETUP_REQ";  // NGAP message type
    json_data["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapData"]
             ["contentId"] = N2_SM_CONTENT_ID;  // NGAP part
    json_data["n2InfoContainer"]["smInfo"]["sNssai"]["sst"] =
        resp->res.get_snssai().sst;
    json_data["n2InfoContainer"]["smInfo"]["sNssai"]["sd"] =
        resp->res.get_snssai().sd;
    // N1N2MsgTxfrFailureNotification
    std::string fmr_format_str = {};
    oai::smf::api::smf_sbi_helper::get_fmt_format_form(
        oai::smf::api::smf_sbi_helper::
            SmfCallbackPathN1N2MessageTransferFailure,
        fmr_format_str);
    callback_uri = smf_cfg->local().get_sbi().get_url(smf_cfg->enable_tls()) +
                   oai::smf::api::smf_sbi_helper::SmfPduSessionBase() +
                   fmt::format(fmr_format_str, supi);
    json_data["n1n2FailureTxfNotifURI"] = callback_uri.c_str();
  }
  // Others information
  // resp->res.n1n2_message_transfer_data["pti"] = 1;  //Don't
  // need this info for the moment
  json_data["pduSessionId"] = resp->res.get_pdu_session_id();

  resp->res.set_json_data(json_data);

  // send ITTI message to APP to trigger N1N2MessageTransfer towards AMFs
  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_APP", resp->get_msg_name());

  int ret = itti_inst->send_msg(resp);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        resp->get_msg_name());
  }
}

//------------------------------------------------------------------------------
// TODO refactor: Break down this function and split logic (e.g. setting PDU
// session values) from actual response, we should only need resp here
void smf_context::send_pdu_session_update_response(
    const std::shared_ptr<itti_sbi_update_sm_context_request>& req,
    const std::shared_ptr<itti_sbi_update_sm_context_response>& resp,
    const session_management_procedures_type_e& session_procedure_type,
    const std::shared_ptr<smf_pdu_session>& sps,
    const smf_policy_report& partial_success_report) {
  std::string n1_sm_msg      = {};
  std::string n1_sm_msg_hex  = {};
  std::string n2_sm_info     = {};
  std::string n2_sm_info_hex = {};

  // TODO: check we got all responses vs
  // resp->res.flow_context_modified

  // SMF registers to the UDM for this PDU Session
  // see TS29503_Nudm_UECM.yaml, Nudm_UECM_Registration:
  // nudm-uecm/v1/{ueId}/registrations/smf-registrations/{pduSessionId}:
  // once, when the PDU session is established (TS 23.502 §4.3.2.2.1). On every
  // other update - AN release, service request, PCF-initiated modification -
  // it re-registered for nothing, and with the UDM slow or absent it held
  // TASK_SMF_SBI, delaying the N1N2 transfers queued behind it.
  if (session_procedure_type == session_management_procedures_type_e::
                                    PDU_SESSION_ESTABLISHMENT_UE_REQUESTED) {
    std::string supi = req->req.get_supi();
    pdu_session_id_t pdu_session_id =
        (pdu_session_id_t) req->req.get_pdu_session_id();

    // Set SMF registration info
    oai::_3gpp::model::SmfRegistration smf_registration = {};
    smf_registration.setSmfInstanceId(smf_app_inst->get_smf_instance_id());
    smf_registration.setPduSessionId(pdu_session_id);
    auto smf_info = smf_cfg->smf()->get_smf_info();
    if (smf_info.getSNssaiSmfInfoList().size() > 0) {
      // Use the first SNssai
      smf_registration.setSingleNssai(
          (smf_info.getSNssaiSmfInfoList()[0]).getSNssai());
    }
    if (smf_info.getTaiList().size() > 0) {
      // Use the first TAI
      smf_registration.setPlmnId((smf_info.getTaiList()[0]).getPlmnId());
    }
    register_with_udm(supi, pdu_session_id, smf_registration);
  }

  // Process the response
  if (resp->res.get_cause() == k5gsmCauseRequestAccepted) {
    switch (session_procedure_type) {
      // PDU Session Establishment UE-Requested
      case session_management_procedures_type_e::
          PDU_SESSION_ESTABLISHMENT_UE_REQUESTED: {
        // No need to create N1/N2 Container, just Cause
        Logger::smf_app().info(
            "PDU Session Establishment Request (UE-Initiated)");
        nlohmann::json json_data = {};
        json_data["cause"]       = resp->res.get_cause();
        resp->res.set_json_data(json_data);

        // Update PDU session status to ACTIVE
        sps->set_pdu_session_status(pdu_session_status_t::Active);

        // set UpCnxState to ACTIVATED
        sps->set_upCnx_state(upCnx_state_e::UPCNX_STATE_ACTIVATED);
        // Display UE Context Info
        Logger::smf_app().info("SMF context: \n %s", toString().c_str());

        // Trigger Event_exposure event
        std::string str_scid = req.get()->scid;
        // TODO: validate the str_scid

        scid_t scid = (scid_t) std::stoul(str_scid, nullptr, 0);
        trigger_ue_ip_change(scid, 1);
        trigger_plmn_change(scid, 1);
        trigger_ddds(scid, 1);
        trigger_pdusesest(scid, 1);
        trigger_flexcn_event(scid, 1);
      } break;

        // UE-Triggered Service Request Procedure (Step 1)
      case session_management_procedures_type_e::
          SERVICE_REQUEST_UE_TRIGGERED_STEP1: {
        // Create N2 SM Information: PDU Session Resource Setup Request
        // Transfer IE

        // N2 SM Information
        smf_n2::get_instance()
            .create_n2_pdu_session_resource_setup_request_transfer(
                resp->res, n2_sm_info_type_e::PDU_RES_SETUP_REQ, n2_sm_info);

        conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
        resp->res.set_n2_sm_information(n2_sm_info_hex);

        // fill the content of SmContextUpdatedData
        nlohmann::json json_data = {};

        json_data["n2SmInfo"]["contentId"] = N2_SM_CONTENT_ID;
        json_data["n2SmInfoType"] = "PDU_RES_SETUP_REQ";  // NGAP message
        json_data["upCnxState"]   = "ACTIVATING";
        resp->res.set_json_data(json_data);
        // TODO: verify whether cause is needed (as in 23.502 but not in 3GPP
        // TS 29.502)

        // Update upCnxState to ACTIVATING
        sps->set_upCnx_state(upCnx_state_e::UPCNX_STATE_ACTIVATING);
      } break;

        // UE-triggered Service Request (Step 2)
      case session_management_procedures_type_e::
          SERVICE_REQUEST_UE_TRIGGERED_STEP2: {
        // No need to create N1/N2 Container, just Cause
        Logger::smf_app().info("UE Triggered Service Request (Step 2)");
        nlohmann::json json_data = {};
        // When the downlink N4 modification fails, its response handler
        // session_update_sm_context_procedure::handle_itti_msg() still answers
        // with an accepted 5GSM cause but puts the session back to
        // DEACTIVATED. Reporting ACTIVATED would tell the AMF a user plane is
        // up that is not, and this is the only place that can say otherwise.
        // An ordinary step 2 (ACTIVATING) and a successful page (ACTIVATED)
        // both take the else and are unaffected.
        if (sps->get_upCnx_state() == upCnx_state_e::UPCNX_STATE_DEACTIVATED) {
          json_data["upCnxState"] = "DEACTIVATED";
          json_data["cause"]      = "INSUFFICIENT_UP_RESOURCES";
        } else {
          json_data["cause"]      = resp->res.get_cause();
          json_data["upCnxState"] = "ACTIVATED";
        }
        resp->res.set_json_data(json_data);
        resp->res.set_http_code(http_status_code::OK);
      } break;

        // PDU Session Modification UE-initiated (Step 2)
      case session_management_procedures_type_e::
          PDU_SESSION_MODIFICATION_UE_INITIATED_STEP2: {
        // No need to create N1/N2 Container
        Logger::smf_app().info(
            "PDU Session Modification UE-initiated (Step 2)");
      } break;

        // PDU Session Modification UE-initiated (Step 3)
      case session_management_procedures_type_e::
          PDU_SESSION_MODIFICATION_UE_INITIATED_STEP3: {
        // No need to create N1/N2 Container, and nothing to release: the
        // session stays up once a modification completes or is rejected
        // (3GPP TS 23.502 section 4.3.3.2). This used to call
        // deallocate_ressources(), which handed the PDR, QER, FAR and URR ids
        // back to their generators and released the UE IP address of a session
        // handle_pdu_session_modification_complete() had just set Active.
        Logger::smf_app().info(
            "PDU Session Modification UE-initiated (Step 3)");
      } break;

      case session_management_procedures_type_e::HO_PATH_SWITCH_REQ: {
        // Create N2 SM Information: Path Switch Request Acknowledge Transfer
        // IE

        // N2 SM Information
        smf_n2::get_instance().create_n2_path_switch_request_ack(
            resp->res, n2_sm_info_type_e::PATH_SWITCH_REQ_ACK, n2_sm_info);

        conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
        resp->res.set_n2_sm_information(n2_sm_info_hex);

        // fill the content of SmContextUpdatedData
        nlohmann::json json_data           = {};
        json_data["n2SmInfo"]["contentId"] = N2_SM_CONTENT_ID;
        json_data["n2SmInfoType"] = "PATH_SWITCH_REQ_ACK";  // NGAP message
        // NGAP message json_data["upCnxState"] ="ACTIVATING";
        resp->res.set_json_data(json_data);

      } break;

      case session_management_procedures_type_e::
          N2_HO_PREPARATION_PHASE_STEP2: {
        // Create N2 SM Information: Handover Command Transfer IE

        // N2 SM Information
        smf_n2::get_instance().create_n2_handover_command_transfer(
            resp->res, n2_sm_info_type_e::HANDOVER_CMD, n2_sm_info);

        conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
        resp->res.set_n2_sm_information(n2_sm_info_hex);

        // fill the content of SmContextUpdatedData
        nlohmann::json json_data = {};

        json_data["n2SmInfo"]["contentId"] = N2_SM_CONTENT_ID;
        json_data["n2SmInfoType"]          = "HANDOVER_CMD";  // NGAP message
        json_data["hoState"]               = "PREPARED";
        resp->res.set_json_data(json_data);

        // Set HO State to prepared
        sps->set_ho_state(ho_state_e::HO_STATE_PREPARED);
      } break;

      case session_management_procedures_type_e::
          PDU_SESSION_MODIFICATION_PCF_INITIATED: {
        // TS 29.512 §4.2.3.2: Acknowledge PCF-initiated SM Policy Association
        // Modification. On partial validation failure, include
        // PartialSuccessReport

        if (partial_success_report.all_rules_valid()) {
          // --- 3GPP TS 29.512 Full Success ---
          resp->res.set_http_code(http_status_code::NO_CONTENT);

          Logger::smf_app().info(
              "PDU Session Modification PCF-initiated: all rules valid, "
              "acknowledging with 204 No Content");

        } else {
          // --- 3GPP TS 29.512 Partial Success ---
          resp->res.set_http_code(http_status_code::OK);
          resp->res.set_json_format("application/json");

          PartialSuccessReport partial_report;

          // Attach failed PCC rule reports
          if (!partial_success_report.rule_reports.empty()) {
            partial_report.setRuleReports(partial_success_report.rule_reports);
          }

          // Attach failed Session rule reports
          if (!partial_success_report.session_rule_reports.empty()) {
            partial_report.setSessRuleReports(
                partial_success_report.session_rule_reports);
          }

          nlohmann::json report_json;
          to_json(report_json, partial_report);

          // TODO: add correct failureCause to common-src. Seems there is a name
          // conflict and the wrong failureCause object is part of
          // PartialSuccessReport
          report_json["failureCause"] = "PCC_RULE_EVENT";

          // Wrap in array for strict 3GPP OpenAPI schema compliance
          nlohmann::json response_body = nlohmann::json::array();
          response_body.push_back(report_json);

          resp->res.set_json_data(response_body);

          Logger::smf_app().warn(
              "PDU Session Modification PCF-initiated: partial failure, "
              "acknowledging with 200 OK and %zu rule report(s)",
              partial_success_report.rule_reports.size());
        }
      } break;
      default: {
        Logger::smf_app().info(
            "Unknown session procedure type %d", (int) session_procedure_type);
      }
    }
  } else {
    resp->res.set_http_code(http_status_code::NOT_ACCEPTABLE);
  }

  // send ITTI message to SMF_APP interface to trigger
  // SessionUpdateSMContextResponse towards AMFs
  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_APP", resp->get_msg_name());
  resp->session_procedure_type = session_procedure_type;
  int ret                      = itti_inst->send_msg(resp);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_APP",
        resp->get_msg_name());
  }

  // The SMF may subscribe to the UE mobility event notification from the AMF
  // (e.g. location reporting, UE  moving into or out of Area Of Interest), by
  // invoking Namf_EventExposure_Subscribe service operation
  // For LADN, the SMF subscribes to the UE moving into or out of LADN service
  // area event notification by providing the LADN DNN as an indicator for the
  // Area Of Interest
  // see step 17@section 4.3.2.2.1@3GPP TS 23.502
}

//------------------------------------------------------------------------------
void smf_context::send_pdu_session_release_response(
    const std::shared_ptr<itti_sbi_release_sm_context_request>& req,
    const std::shared_ptr<itti_sbi_release_sm_context_response>& resp,
    const session_management_procedures_type_e& session_procedure_type,
    const std::shared_ptr<smf_pdu_session>& sps) {
  if (resp->res.get_cause() == k5gsmCauseRequestAccepted) {
    switch (session_procedure_type) {
      case session_management_procedures_type_e::
          PDU_SESSION_RELEASE_UE_REQUESTED_STEP1: {
        // UE-initiated PDU Session Release
        Logger::smf_app().info("PDU Session Release UE-initiated (Step 1))");
        std::shared_ptr<pdu_session_release_sm_context_response>
            session_release_msg =
                std::make_shared<pdu_session_release_sm_context_response>(
                    resp->res);

        // Create N1 SM message (PDU Session Release Command)
        std::string n1_sm_msg     = {};
        std::string n1_sm_msg_hex = {};
        smf_n1::get_instance().create_n1_pdu_session_release_command(
            session_release_msg, n1_sm_msg,
            k5gsmCauseRegularDeactivation);  // TODO:
                                             // check
                                             // Cause
        conv::convert_string_2_hex(n1_sm_msg, n1_sm_msg_hex);
        resp->res.set_n1_sm_message(n1_sm_msg_hex);

        // Create N2 SM info (if the UP connection of the PDU Session is
        // active)
        if (sps->get_upCnx_state() == upCnx_state_e::UPCNX_STATE_ACTIVATED) {
          // N2 SM Information
          std::string n2_sm_info     = {};
          std::string n2_sm_info_hex = {};
          oai::ngap::Cause cause     = {};
          cause.set(1, Ngap_Cause_PR_radioNetwork);  // TODO: to be completed,
                                                     // here's just an example
          smf_n2::get_instance()
              .create_n2_pdu_session_resource_release_command_transfer(
                  cause, n2_sm_info_type_e::PDU_RES_REL_CMD, n2_sm_info);
          conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
          resp->res.set_n2_sm_information(n2_sm_info_hex);

          // Prepare response to send to AMF
          // (PDUSession_UpdateSMContextResponse)
          nlohmann::json sm_context_response_data = {};
          sm_context_response_data["n1SmMsg"]["contentId"] =
              oai::utils::N1_SM_CONTENT_ID;
          sm_context_response_data["n2SmInfo"]["contentId"] = N2_SM_CONTENT_ID;
          sm_context_response_data["n2SmInfoType"] =
              "PDU_RES_REL_CMD";  // NGAP message

          resp->res.set_json_data(sm_context_response_data);
        } else {
          // fill the content of SmContextUpdatedData
          nlohmann::json json_data          = {};
          json_data["n1SmMsg"]["contentId"] = oai::utils::N1_SM_CONTENT_ID;
          resp->res.set_json_data(json_data);
        }

        // Update PDU session status to PDU_SESSION_INACTIVE_PENDING
        sps->set_pdu_session_status(pdu_session_status_t::InactivePending);

        // set UpCnxState to DEACTIVATED
        sps->set_upCnx_state(upCnx_state_e::UPCNX_STATE_DEACTIVATED);

        // TODO: To be completed
        // TODO: start timer T3592 (see Section 6.3.3@3GPP TS 24.501)
        // get smf_pdu_session and set the corresponding timer

        scid_t scid = {};
        try {
          scid = (scid_t) std::stoul(req->scid, nullptr, 10);
        } catch (const std::exception& e) {
          Logger::smf_n1().warn(
              "Error when converting from string to int for SCID, "
              "error: %s",
              e.what());
          // TODO Stefan: I could not find a better response code here
          smf_app_inst->trigger_update_context_error_response(
              http_status_code::FORBIDDEN,
              PDU_SESSION_APPLICATION_ERROR_NETWORK_FAILURE, resp->pid);
          return;
        }
        resp->res.set_http_code(http_status_code::OK);

        // Store the context for the timer handling
        sps.get()->set_pending_n11_msg(
            std::dynamic_pointer_cast<itti_sbi_msg>(resp));
        sps.get()->set_number_retransmission_T3592(0);

        sps->timer_T3592 = itti_inst->timer_setup(
            T3592_TIMER_VALUE_SEC, 0, TASK_SMF_APP, TASK_SMF_APP_TRIGGER_T3592,
            scid);
        // Nothing is released here on purpose. The session is released once the
        // UE has confirmed with a PDU Session Release Complete, which
        // handle_pdu_session_update_sm_context_request acts on, or on the last
        // expiry of T3592 if that confirmation never comes.
        //
        // Releasing at this point instead would free the resources before the
        // UE has answered. That is what broke a real UE: the ids went back to
        // their generators early, and the next establishment was rejected by
        // the RAN with 5GSM cause #26, insufficient resources.
      } break;
        // PDU Session Release UE-initiated (Step 2)
      case session_management_procedures_type_e::
          PDU_SESSION_RELEASE_UE_REQUESTED_STEP2: {
        // No need to create N1/N2 Container
        Logger::smf_app().info("PDU Session Release UE-initiated (Step 2)");
        // TODO: To be completed
      } break;

        // PDU Session Release UE-initiated (Step 3)
      case session_management_procedures_type_e::
          PDU_SESSION_RELEASE_UE_REQUESTED_STEP3: {
        // No need to create N1/N2 Container
        Logger::smf_app().info("PDU Session Release UE-initiated (Step 3)");
      } break;

      case session_management_procedures_type_e::
          PDU_SESSION_RELEASE_AMF_INITIATED: {
        Logger::smf_app().info("PDU Session Release AMF-initiated");
        // clear the resources including addresses allocated to this Session and
        // associated QoS flows
        sps->deallocate_ressources(resp->res.get_dnn());
        // TODO: To be completed
      } break;

      case session_management_procedures_type_e::
          PDU_SESSION_MODIFICATION_PCF_INITIATED: {
        Logger::smf_app().info("PDU Session Release PCF-initiated");
        // TODO [PCF-POLICY]: Implement PCF-initiated Session
        // Release/Termination Note: This is DIFFERENT from modification -
        // handles TerminationNotification
        //
        // Task: Handle PCF TerminationNotification
        //   1. Extract termination reason from PCF request:
        //      - Parse TerminationNotification from JSON
        //      - Reason codes: UE_TERMINATION, REALLOCATION_OF_CREDIT, etc.
        //   2. Clean up policy associations:
        //      - Remove SM Policy Association from PCF
        //      - Cleanup app-session to SM-policy binding
        //      - Delete stored policy decisions (Phase 4)
        //   3. Trigger PDU session release procedure:
        //      - Follow normal session release flow
        //      - Release all QoS flows (Phase 3)
        //      - Send N4 Session Deletion to UPF
        //      - Send N2 Session Release to RAN
        //   4. Respond to PCF:
        //      - HTTP 204 No Content on success
        //      - HTTP 500 on internal error
        //
        // Standards:
        //   - TS 29.514 §4.2.5.3 (Termination Notification)
        //   - TS 29.512 §4.2.4 (SM Policy Association Termination)
        //   - TS 23.502 §4.3.4 (PDU Session Release)
      } break;

      case session_management_procedures_type_e::DEREGISTRATION_UE_INITIATED: {
        Logger::smf_app().info("UE-initiated Deregistration");
        resp->res.set_http_code(http_status_code::NO_CONTENT);
        // clear the resources including addresses allocated to this Session and
        // associated QoS flows
        sps->deallocate_ressources(resp->res.get_dnn());
      } break;

      default: {
        resp->res.set_http_code(http_status_code::NO_CONTENT);
      }
    }

  } else {
    resp->res.set_http_code(http_status_code::NOT_ACCEPTABLE);
  }

  // send ITTI message to SMF_APP interface to trigger the response towards
  // AMFs
  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_APP", resp->get_msg_name());
  int ret = itti_inst->send_msg(resp);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_APP",
        resp->get_msg_name());
  }
}

//------------------------------------------------------------------------------
bool smf_context::register_with_udm(
    const std::string& supi, const pdu_session_id_t& pdu_session_id,
    const oai::_3gpp::model::SmfRegistration& smf_registration) {
  Logger::smf_sbi().debug(
      "Register with the UDM for this PDU Session (ID %d)", pdu_session_id);

  nlohmann::json smf_registration_json = {};
  to_json(smf_registration_json, smf_registration);

  // Sent without waiting for the answer, as deregister_with_udm() does. The
  // answer is not used, and waiting for it held TASK_SMF_APP - and with it the
  // SM context update answer to the AMF - for up to KFutureStatusTimeoutMs
  // whenever the UDM was slow or absent. Promise ID 0: the SBI task resolves
  // no promise.
  std::shared_ptr<itti_sbi_register_with_udm> itti_msg =
      std::make_shared<itti_sbi_register_with_udm>(
          TASK_SMF_APP, TASK_SMF_SBI, 0);

  itti_msg->supi             = supi;
  itti_msg->pdu_session_id   = pdu_session_id;
  itti_msg->smf_registration = smf_registration_json;

  int ret = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
    return false;
  }
  return true;
}

//------------------------------------------------------------------------------
void smf_context::deregister_with_udm(
    const std::string& supi, const pdu_session_id_t& pdu_session_id) {
  Logger::smf_sbi().debug(
      "Deregister with the UDM for this PDU Session (ID %d)", pdu_session_id);

  std::shared_ptr<itti_sbi_deregister_with_udm> itti_msg =
      std::make_shared<itti_sbi_deregister_with_udm>(
          TASK_SMF_APP, TASK_SMF_SBI);

  itti_msg->supi           = supi;
  itti_msg->pdu_session_id = pdu_session_id;

  int ret = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//------------------------------------------------------------------------------
bool smf_context::add_sdm_subscription(
    const std::string& key,
    const std::shared_ptr<oai::_3gpp::model::SdmSubscription>&
        sdm_subscription) {
  std::unique_lock lock(
      m_sdm_subscriptions,
      std::defer_lock);  // Do not lock it first
  Logger::smf_app().info("Add SDM Subscription with key %s", key);

  if (sdm_subscriptions.count(key) > 0) {
    Logger::smf_app().error(
        "Failed to add SDM Subscription with key %s existed", key);
    return false;
  } else {
    lock.lock();  // Lock it here
    sdm_subscriptions.insert(
        std::pair<
            std::string, std::shared_ptr<oai::_3gpp::model::SdmSubscription>>(
            key, sdm_subscription));

    Logger::smf_app().debug(
        "SDM Subscription with key %s has been added successfully", key);
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
void smf_context::get_sdm_subscription(
    const std::string& key,
    std::shared_ptr<oai::_3gpp::model::SdmSubscription>& sdm_subscription)
    const {
  std::shared_lock lock(m_sdm_subscriptions);
  if (sdm_subscriptions.count(key) > 0) {
    if (sdm_subscriptions.at(key)) sdm_subscription = sdm_subscriptions.at(key);
  }
}

//------------------------------------------------------------------------------
void smf_context::unsubscribe_sdm_subscriptions(
    const std::string& supi,
    const std::shared_ptr<oai::_3gpp::model::SdmSubscription>&
        sdm_subscription) {
  if (!sdm_subscription) return;
  nlohmann::json sdm_subscription_json = {};
  to_json(sdm_subscription_json, *sdm_subscription.get());

  std::shared_ptr<itti_sbi_unsubscribe_sdm_subscriptions> itti_msg =
      std::make_shared<itti_sbi_unsubscribe_sdm_subscriptions>(
          TASK_SMF_APP, TASK_SMF_SBI);

  itti_msg->supi            = supi;
  itti_msg->subscription_id = sdm_subscription->getSubscriptionId();

  int ret = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}
