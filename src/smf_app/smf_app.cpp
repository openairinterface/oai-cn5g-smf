/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "smf_app.hpp"

#include <boost/algorithm/string.hpp>
#include <boost/uuid/random_generator.hpp>
#include <boost/uuid/uuid_io.hpp>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <random>
#include <stdexcept>

#include "3gpp_24.007.hpp"
#include "3gpp_24.501.hpp"
#include "3gpp_29.500.h"
#include "3gpp_29.502.h"
#include "3gpp_29.512.h"
#include "Nas5gsmMessage.hpp"
#include "PduSessionEstablishmentAccept.hpp"
#include "PduSessionEstablishmentReject.hpp"
#include "PduSessionEstablishmentRequest.hpp"
#include "ProblemDetails.h"
#include "RefToBinaryData.h"
#include "SmContextCreateError.h"
#include "SmContextCreatedData.h"
#include "SmContextMessage.h"
#include "SmContextUpdateError.h"
#include "common_defs.h"
#include "common_defs.hpp"
#include "conversions.hpp"
#include "fqdn.hpp"
#include "itti.hpp"
#include "itti_msg_nx.hpp"
#include "logger.hpp"
#include "pfcp.hpp"
#include "smf.h"
#include "smf_3gpp_conversions.hpp"
#include "smf_config.hpp"
#include "smf_event.hpp"
#include "smf_n1.hpp"
#include "smf_n4.hpp"
#include "smf_paa_dynamic.hpp"
#include "smf_pfcp_association.hpp"
#include "smf_sbi.hpp"
#include "string.hpp"
#include "utils.hpp"
#include "mime_parser.hpp"
#include "SdmSubscription.h"
#include "smf_sbi_helper.hpp"
#include "http_definitions.hpp"
#include "SearchResult.h"
#include "SessionRuleReport.h"
#include "RuleReport.h"
#include "ErrorReport.h"

using namespace oai::app::smf;
using namespace oai::config::smf;
using namespace oai::_3gpp::model;
using namespace oai::_3gpp::model;
using namespace oai::utils;
using namespace oai::common::sbi;

#define PFCP_ASSOC_RETRY_COUNT 10
#define PFCP_ASSOC_RESP_WAIT 2

extern oai::app::smf::smf_app* smf_app_inst;
extern std::unique_ptr<oai::config::smf::smf_config> smf_cfg;
oai::app::smf::smf_n4* smf_n4_inst   = nullptr;
oai::app::smf::smf_sbi* smf_sbi_inst = nullptr;
extern itti_mw* itti_inst;

void smf_app_task(void*);

//------------------------------------------------------------------------------
static void send_n4_session_deletion_for_stale_session(
    const std::shared_ptr<smf_pdu_session>& stale_session) {
  if (!stale_session) return;
  if (stale_session->up_fseid.seid == 0) {
    Logger::smf_app().debug(
        "Stale PDU Session has no UPF SEID, skip N4 Session Deletion");
    return;
  }

  std::shared_ptr<upf_graph> graph =
      stale_session->get_session_handler()->get_session_graph();
  if (!graph) {
    Logger::smf_app().warn(
        "Stale PDU Session has no UPF graph, skip N4 Session Deletion");
    return;
  }

  graph->start_asynch_dfs_procedure(false);
  while (true) {
    std::vector<std::shared_ptr<qos_upf_edge>> dl_edges;
    std::vector<std::shared_ptr<qos_upf_edge>> ul_edges;
    std::shared_ptr<pfcp_association> current_upf = {};

    graph->dfs_next_upf(dl_edges, ul_edges, current_upf);
    if (!current_upf) break;

    auto n4_triggered = std::make_shared<itti_n4_session_deletion_request>(
        TASK_SMF_APP, TASK_SMF_N4);
    n4_triggered->seid = stale_session->up_fseid.seid;
    n4_triggered->trxn_id =
        oai::utils::uint_uid_generator<uint64_t>::get_instance().get_uid();
    n4_triggered->r_endpoint =
        endpoint(current_upf->node_id.u1.ipv4_address, pfcp::default_port);

    Logger::smf_app().info(
        "Sending N4 Session Deletion for stale PDU Session (SEID " SEID_FMT
        ") to UPF %s",
        n4_triggered->seid, current_upf->get_printable_name().c_str());
    int ret = itti_inst->send_msg(n4_triggered);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_N4",
          n4_triggered->get_msg_name());
    }
  }
}

//------------------------------------------------------------------------------
int smf_app::apply_config() {
  Logger::smf_app().info("Apply config...");

  paa_t paa   = {};
  int pool_id = 0;
  for (std::map<std::string, dnn_t>::const_iterator it = smf_cfg->dnns.begin();
       it != smf_cfg->dnns.end(); it++) {
    if ((it->second.pdu_session_type.pdu_session_type ==
         PDU_SESSION_TYPE_E_IPV4) or
        (it->second.pdu_session_type.pdu_session_type ==
         PDU_SESSION_TYPE_E_IPV4V6)) {
      int range = be32toh(it->second.ue_pool_range_high.s_addr) -
                  be32toh(it->second.ue_pool_range_low.s_addr);
      paa_dynamic::get_instance().add_pool(
          it->second.dnn, pool_id, it->second.ue_pool_range_low, range);
      // TODO: check with dnn_label
      Logger::smf_app().info("Applied config %s", it->second.dnn.c_str());
      paa.ipv4_address = it->second.ue_pool_range_low;
      std::string ipv4_addr(inet_ntoa(paa.ipv4_address));
      Logger::smf_app().info("PAA Ipv4: %s", ipv4_addr.c_str());
    }

    if ((it->second.pdu_session_type.pdu_session_type ==
         PDU_SESSION_TYPE_E_IPV6) or
        (it->second.pdu_session_type.pdu_session_type ==
         PDU_SESSION_TYPE_E_IPV4V6)) {
      paa_dynamic::get_instance().add_pool(
          it->second.dnn, pool_id, it->second.paa_pool6_prefix,
          it->second.paa_pool6_prefix_len);
      paa.ipv6_address = it->second.paa_pool6_prefix;

      // TODO: check with dnn_label
      Logger::smf_app().info(
          "Applied config for IPv6 %s", it->second.dnn.c_str());
    }

    pool_id++;
  }

  Logger::smf_app().info("Applied config");
  return RETURNok;
}

//------------------------------------------------------------------------------
uint64_t smf_app::generate_seid() {
  return seid_generator.get_uid();
}

uint32_t smf_app::generate_teid() {
  return teid_generator.get_uid();
}

void smf_app::free_teid(const uint32_t& teid) {
  teid_generator.free_uid(teid);
}

//------------------------------------------------------------------------------
void smf_app::generate_smf_context_ref(std::string& smf_ref) {
  smf_ref = std::to_string(generate_smf_context_ref());
}

//------------------------------------------------------------------------------
scid_t smf_app::generate_smf_context_ref() {
  return sm_context_ref_offset + sm_context_ref_generator.get_uid();
}

//------------------------------------------------------------------------------
evsub_id_t smf_app::generate_ev_subscription_id() {
  return evsub_id_generator.get_uid();
}

//------------------------------------------------------------------------------
void smf_app::free_seid_n4(const uint64_t& seid) {
  seid_generator.free_uid(seid);
}

//------------------------------------------------------------------------------
void smf_app::set_seid_2_smf_context(
    const seid_t& seid, std::shared_ptr<smf_context>& pc) {
  std::unique_lock lock(m_seid2smf_context);
  seid2smf_context[seid] = pc;
}

//------------------------------------------------------------------------------
bool smf_app::seid_2_smf_context(
    const seid_t& seid, std::shared_ptr<smf_context>& pc) const {
  std::shared_lock lock(m_seid2smf_context);
  std::map<seid_t, std::shared_ptr<smf_context>>::const_iterator it =
      seid2smf_context.find(seid);
  if (it != seid2smf_context.end()) {
    pc = it->second;
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
void smf_app::delete_smf_context(std::shared_ptr<smf_context> spc) {
  std::unique_lock lock(m_supi2smf_context);
  supi2smf_context.erase(spc.get()->get_supi());
}

//------------------------------------------------------------------------------
void smf_app::restore_n4_sessions(const seid_t& seid) const {
  std::shared_lock lock(m_seid2smf_context);
  // TODO
}

//------------------------------------------------------------------------------
void smf_app_task(void*) {
  const task_id_t task_id = TASK_SMF_APP;
  itti_inst->notify_task_ready(task_id);

  do {
    std::shared_ptr<itti_msg> shared_msg = itti_inst->receive_msg(task_id);
    auto* msg                            = shared_msg.get();
    switch (msg->msg_type) {
      case N4_ASSOCIATION_TRIGGER_WITH_RETRY:
        smf_app_inst->handle_itti_msg(
            std::static_pointer_cast<itti_n4_association_retry>(shared_msg));
        break;

      case N4_SESSION_ESTABLISHMENT_RESPONSE:
        if (itti_n4_session_establishment_response* m =
                dynamic_cast<itti_n4_session_establishment_response*>(msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case N4_SESSION_MODIFICATION_RESPONSE:
        if (itti_n4_session_modification_response* m =
                dynamic_cast<itti_n4_session_modification_response*>(msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case N4_SESSION_DELETION_RESPONSE:
        if (itti_n4_session_deletion_response* m =
                dynamic_cast<itti_n4_session_deletion_response*>(msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case N4_SESSION_REPORT_REQUEST:
        smf_app_inst->handle_itti_msg(
            std::static_pointer_cast<itti_n4_session_report_request>(
                shared_msg));
        break;

      case N4_NODE_FAILURE:
        smf_app_inst->handle_itti_msg(
            std::static_pointer_cast<itti_n4_node_failure>(shared_msg));
        break;

      case N11_SESSION_N1N2_MESSAGE_TRANSFER_RESPONSE_STATUS:
        if (itti_sbi_n1n2_message_transfer_response_status* m =
                dynamic_cast<itti_sbi_n1n2_message_transfer_response_status*>(
                    msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case N11_SESSION_CREATE_SM_CONTEXT_RESPONSE:
        if (itti_sbi_create_sm_context_response* m =
                dynamic_cast<itti_sbi_create_sm_context_response*>(msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE:
        if (itti_sbi_update_sm_context_response* m =
                dynamic_cast<itti_sbi_update_sm_context_response*>(msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE:
        if (itti_sbi_release_sm_context_response* m =
                dynamic_cast<itti_sbi_release_sm_context_response*>(msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case N11_REGISTER_NF_INSTANCE_RESPONSE:
        if (itti_sbi_register_nf_instance_response* m =
                dynamic_cast<itti_sbi_register_nf_instance_response*>(msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case N11_UPDATE_NF_INSTANCE_RESPONSE:
        if (itti_sbi_update_nf_instance_response* m =
                dynamic_cast<itti_sbi_update_nf_instance_response*>(msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case N11_SUBSCRIBE_UPF_STATUS_NOTIFY_RESPONSE:
        if (itti_sbi_subscribe_upf_status_notify_response* m =
                dynamic_cast<itti_sbi_subscribe_upf_status_notify_response*>(
                    msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case SBI_SUBSCRIBE_SDM_SUBSCRIPTIONS_RESPONSE:
        if (itti_sbi_subscribe_sdm_subscriptions_response* m =
                dynamic_cast<itti_sbi_subscribe_sdm_subscriptions_response*>(
                    msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case SBI_DISCOVER_UPF_RESPONSE:
        if (itti_sbi_discover_upf_response* m =
                dynamic_cast<itti_sbi_discover_upf_response*>(msg)) {
          smf_app_inst->handle_itti_msg(std::ref(*m));
        }
        break;

      case TIME_OUT:
        if (itti_msg_timeout* to = dynamic_cast<itti_msg_timeout*>(msg)) {
          Logger::smf_app().info("TIME-OUT event timer id %d", to->timer_id);
          switch (to->arg1_user) {
            case TASK_SMF_APP_TRIGGER_T3591:
              smf_app_inst->timer_t3591_timeout(
                  to->timer_id, (scid_t) to->arg2_user);
              break;
            case TASK_SMF_APP_TIMEOUT_NRF_HEARTBEAT:
              smf_app_inst->timer_nrf_heartbeat_timeout(
                  to->timer_id, to->arg2_user);
              break;
            case TASK_SMF_APP_TIMEOUT_NRF_DEREGISTRATION:
              smf_app_inst->timer_nrf_deregistration(
                  to->timer_id, to->arg2_user);
              break;
            case TASK_SMF_APP_TIMEOUT_NRF_REGISTRATION:
              smf_app_inst->timer_nrf_registration(to->timer_id, to->arg2_user);
              break;
            case TASK_SMF_APP_TIMEOUT_NRF_NF_SUBSCRIBE_NOTIFY:
              smf_app_inst->timer_nrf_subscribe_notify(
                  to->timer_id, to->arg2_user);
              break;
            default:;
          }
        }
        break;

      case TERMINATE:
        if (itti_msg_terminate* terminate =
                dynamic_cast<itti_msg_terminate*>(msg)) {
          Logger::smf_app().info("Received terminate message");
          return;
        }
        break;

      case HEALTH_PING:
        break;

      default:
        Logger::smf_app().info("no handler for msg type %d", msg->msg_type);
    }
  } while (true);
}

//------------------------------------------------------------------------------
smf_app::smf_app(const std::string& config_file)
    : m_seid2smf_context(),
      m_supi2smf_context(),
      m_scid2smf_context(),
      m_promises() {
  Logger::smf_app().startup("Starting...");

  supi2smf_context = {};
  // Below 2^30, so that the references stay below 2^31 for a run that issues
  // fewer than 2^30 contexts: they are parsed back with std::stoi.
  sm_context_ref_offset = std::random_device{}() % (1u << 30);

  apply_config();

  if (itti_inst->create_task(TASK_SMF_APP, smf_app_task, nullptr)) {
    Logger::smf_app().error("Cannot create task TASK_SMF_APP");
    throw std::runtime_error("Cannot create task TASK_SMF_APP");
  }

  try {
    smf_n4_inst  = new smf_n4();
    smf_sbi_inst = new smf_sbi();
  } catch (std::exception& e) {
    Logger::smf_app().error("Cannot create SMF_APP: %s", e.what());
    throw;
  }

  // Generate NF Instance ID (UUID)
  generate_uuid();

  // Generate NF profile for this instance
  generate_smf_profile();

  Logger::smf_app().startup("Started");
}

//------------------------------------------------------------------------------
smf_app::~smf_app() {
  Logger::smf_app().debug("Delete SMF_APP instance...");
  // TODO: Unregister NRF
  if (smf_n4_inst) delete smf_n4_inst;
  if (smf_sbi_inst) delete smf_sbi_inst;
}

//------------------------------------------------------------------------------
void smf_app::start() {
  if (smf_app_inst) {
    // Register to NRF if needed
    if (smf_cfg->register_nrf()) {
      register_to_nrf();
    }
  }
}

//------------------------------------------------------------------------------
void smf_app::stop() {
  if (smf_app_inst) {
    smf_app_inst->deregister_to_nrf();
  }
}

//------------------------------------------------------------------------------
void smf_app::start_nf_discovery() {
  // Discovery UPF via NRF
  if (smf_cfg->register_nrf()) {
    trigger_upf_discovery();
    trigger_upf_status_notification_subscribe();
  }

  // Associate with the UPF configured statically in the config file event if
  // NRF discovery is disabled
  for (auto upf : smf_cfg->smf()->get_upfs()) {
    if (!smf_cfg->register_nrf() or upf.enable_upf_wo_nf_discovery()) {
      for (int i = 0; i < PFCP_ASSOC_RETRY_COUNT; i++) {
        start_upf_association(upf);
        sleep(PFCP_ASSOC_RESP_WAIT);
        std::shared_ptr<pfcp_association> sa = {};
        if (!pfcp_associations::get_instance().get_association(
                upf.get_node_id(), sa))
          Logger::smf_app().warn(
              "Failed to receive PFCP Association Response, Retrying .....!!");
        else
          break;
      }
    }
  }
}

//------------------------------------------------------------------------------
void smf_app::start_upf_association(oai::config::smf::upf& upf_cfg) {
  Logger::smf_app().debug("Start a PFCP Association procedure with an UPF");
  std::time_t time_epoch = std::time(nullptr);
  uint64_t tv_ntp        = time_epoch + SECONDS_SINCE_FIRST_EPOCH;

  pfcp::node_id_t node_id_tmp = upf_cfg.get_node_id();
  // Resolve FQDN/IP addr if necessary
  if (!oai::utils::fqdn::resolve(node_id_tmp)) {
    Logger::smf_app().warn(
        "Resolving of PFCP Node ID not possible. Do not send UPF association");
    return;
  }
  upf_cfg.set_node_id(node_id_tmp);
  pfcp_associations::get_instance().add_peer_candidate_node(upf_cfg);
  auto n4_asc = std::make_shared<itti_n4_association_setup_request>(
      TASK_SMF_APP, TASK_SMF_N4);

  pfcp::cp_function_features_s cp_function_features;
  cp_function_features      = {};
  cp_function_features.load = 1;
  cp_function_features.ovrl = 1;

  pfcp::node_id_t this_node_id = {};
  if (smf_cfg->get_pfcp_node_id(this_node_id) == RETURNok) {
    n4_asc->pfcp_ies.set(this_node_id);
    pfcp::recovery_time_stamp_t r = {.recovery_time_stamp = (uint32_t) tv_ntp};
    n4_asc->pfcp_ies.set(r);
    n4_asc->pfcp_ies.set(cp_function_features);
    pfcp::node_id_t node_id = upf_cfg.get_node_id();

    if (node_id.node_id_type == pfcp::NODE_ID_TYPE_IPV4_ADDRESS ||
        node_id.node_id_type == pfcp::NODE_ID_TYPE_FQDN) {
      n4_asc->r_endpoint =
          endpoint(node_id.u1.ipv4_address, pfcp::default_port);
      int ret = itti_inst->send_msg(n4_asc);
      if (RETURNok != ret) {
        Logger::smf_app().error(
            "Could not send ITTI message %s to task TASK_SMF_N4",
            n4_asc.get()->get_msg_name());
      }
    } else {
      Logger::smf_app().warn("Start_association() node_id IPV6! Not supported");
    }
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(std::shared_ptr<itti_n4_association_retry> snar) {
  oai::config::smf::upf upf_cfg = snar->upf_cfg;

  for (int i = 0; i < PFCP_ASSOC_RETRY_COUNT; i++) {
    smf_app_inst->start_upf_association(upf_cfg);
    sleep(PFCP_ASSOC_RESP_WAIT);
    std::shared_ptr<pfcp_association> sa = {};
    if (not pfcp_associations::get_instance().get_association(
            upf_cfg.get_node_id(), sa))
      Logger::smf_app().warn(
          "Failed to receive PFCP Association Response, Retrying "
          ".....!!");
    else
      break;
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(itti_n4_session_establishment_response& seresp) {
  std::shared_ptr<smf_context> pc = {};
  if (seid_2_smf_context(seresp.seid, pc)) {
    pc.get()->handle_itti_msg(seresp);
  } else {
    Logger::smf_app().debug(
        "Received N4 Session Establishment Response seid" TEID_FMT
        "  pfcp_tx_id %" PRIX64 ", smf_context not found, discarded!",
        seresp.seid, seresp.trxn_id);
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(itti_n4_session_modification_response& smresp) {
  std::shared_ptr<smf_context> pc = {};
  if (seid_2_smf_context(smresp.seid, pc)) {
    pc.get()->handle_itti_msg(smresp);
  } else {
    Logger::smf_app().debug(
        "Received N4 Session Modification Response seid" TEID_FMT
        "  pfcp_tx_id %" PRIX64 ", smf_context not found, discarded!",
        smresp.seid, smresp.trxn_id);
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(itti_n4_session_deletion_response& smresp) {
  std::shared_ptr<smf_context> pc = {};
  if (seid_2_smf_context(smresp.seid, pc)) {
    pc.get()->handle_itti_msg(smresp);
    // TODO: Delete SM Context if there's no PDU Session associated with this
    // context
  } else {
    Logger::smf_app().debug(
        "Received N4 Session Deletion Response seid" TEID_FMT
        "  pfcp_tx_id %" PRIX64 ", smf_context not found, discarded!",
        smresp.seid, smresp.trxn_id);
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(
    std::shared_ptr<itti_n4_session_report_request> snr) {
  std::shared_ptr<smf_context> pc = {};
  if (seid_2_smf_context(snr->seid, pc)) {
    pc.get()->handle_itti_msg(snr);
  } else {
    Logger::smf_app().debug(
        "Received N4 Session Report Request seid" TEID_FMT
        "  pfcp_tx_id %" PRIX64 ", smf_context not found, discarded!",
        snr->seid, snr->trxn_id);
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(std::shared_ptr<itti_n4_node_failure> snf) {
  pfcp::node_id_t node_id = snf->node_id;

  for (auto it : scid2smf_context) {
    std::shared_ptr<smf_context> sc = {};
    if (is_supi_2_smf_context(it.second->supi)) {
      sc = supi_2_smf_context(it.second->supi);
    }
    if (sc.get() == nullptr) {
      Logger::smf_app().debug("No SMF Context found");
      return;
    }

    std::map<pdu_session_id_t, std::shared_ptr<smf_pdu_session>> sessions;
    sc.get()->get_pdu_sessions(sessions);
    // TODO commented out because this code does not anything (except logging)
    // when does this happen? when a pfcp association fails? Then we need to
    // remove all the other PFCP sessions in this graph and remove the PDU
    // session as well
    /*
    for (auto s : sessions) {
      pfcp::node_id_t n = s.second->get_upf_node_id();
      if (n == node_id) {
        Logger::smf_app().debug(
            "Remove the associated PDU session (SUPI " SUPI_64_FMT
            ", PDU Sessin Id %d)",
            supi64, it.first);
        // TODO: remove the session
      }
    } */
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(
    itti_sbi_n1n2_message_transfer_response_status& m) {
  Logger::smf_app().info("Process N1N2MessageTransfer Response");

  switch (m.procedure_type) {
    case session_management_procedures_type_e::
        PDU_SESSION_ESTABLISHMENT_UE_REQUESTED: {
      // Update PDU Session accordingly
      Logger::smf_app().info("PDU_SESSION_ESTABLISHMENT_UE_REQUESTED");
      uint8_t status      = {pdu_session_status_t::Inactive};
      upCnx_state_e state = {upCnx_state_e::UPCNX_STATE_DEACTIVATED};

      if ((m.response_code == http_status_code::OK) or
          (m.response_code == http_status_code::ACCEPTED)) {
        if (m.msg_type == kPduSessionEstablishmentReject) {
          status = pdu_session_status_t::Inactive;
        } else if (m.msg_type == kPduSessionEstablishmentAccept) {
          status = pdu_session_status_t::EstablishmentPending;
          // state  = upCnx_state_e::UPCNX_STATE_ACTIVATING;
        }
        update_pdu_session_status(m.scid, status);
        update_pdu_session_upCnx_state(m.scid, state);
        Logger::smf_app().debug(
            "Got successful response from AMF (response code %d), set session "
            "status to %s",
            m.response_code, get_pdu_session_status_str(status));
      } else {
        // TODO:
        Logger::smf_app().debug(
            "Got response from AMF (response code %d)", m.response_code);
      }
    } break;

    case session_management_procedures_type_e::
        SERVICE_REQUEST_NETWORK_TRIGGERED: {
      Logger::smf_app().debug(
          "Got response from AMF (response code %d) with cause %s",
          m.response_code, m.cause.c_str());
      if ((m.response_code != http_status_code::OK) and
          (m.response_code != http_status_code::ACCEPTED)) {
        Logger::smf_app().debug("Send failure indication to UPF");
        // TODO: to be completed
        pfcp::node_id_t up_node_id = {};
        // Get UPF node
        std::shared_ptr<smf_context_ref> scf = {};
        if (smf_app_inst->is_scid_2_smf_context(m.scid)) {
          scf = scid_2_smf_context(m.scid);
          // up_node_id = scf.get()->upf_node_id;
        } else {
          Logger::smf_app().warn(
              "SM Context associated with this id " SCID_FMT " does not exit!",
              m.scid);
          return;
        }

        std::shared_ptr<smf_context> sc = {};
        if (is_supi_2_smf_context(scf.get()->supi)) {
          Logger::smf_app().debug(
              "Update SMF context with SUPI %s", scf.get()->supi);
          sc = supi_2_smf_context(scf.get()->supi);
        }

        if (sc.get() == nullptr) {
          Logger::smf_app().warn(
              "SM Context associated with this id " SCID_FMT " does not exit!",
              m.scid);
          return;
        }

        std::shared_ptr<smf_pdu_session> sp = {};
        if (!sc.get()->find_pdu_session(scf.get()->pdu_session_id, sp)) {
          Logger::smf_app().warn("PDU session context does not exist!");
          return;
        }

        // TODO when is this triggered and what should we do in that case?

        std::shared_ptr<upf_graph> graph =
            sp->get_session_handler()->get_session_graph();
        if (!graph) {
          Logger::smf_app().warn("PDU sessions graph does not exist!");
          return;
        }
        std::vector<std::shared_ptr<qos_upf_edge>> dl_edges;
        std::vector<std::shared_ptr<qos_upf_edge>> ul_edges;
        std::shared_ptr<pfcp_association> current_upf;
        // TODO what is exactly happening here or should happen?
        // and why is this not in the procedure?
        graph->start_asynch_dfs_procedure(true);
        graph->dfs_next_upf(dl_edges, ul_edges, current_upf);

        if (!current_upf) {
          Logger::smf_app().warn("Could not select UPF in graph!");
          return;
        }

        up_node_id = current_upf->node_id;

        std::shared_ptr<itti_n4_session_failure_indication>
            itti_n4_failure_indication =
                std::make_shared<itti_n4_session_failure_indication>(
                    TASK_SMF_APP, TASK_SMF_N4);

        itti_n4_failure_indication->seid    = m.seid;
        itti_n4_failure_indication->trxn_id = m.trxn_id;
        itti_n4_failure_indication->r_endpoint =
            endpoint(up_node_id.u1.ipv4_address, pfcp::default_port);

        Logger::smf_app().info(
            "Sending ITTI message %s to task TASK_SMF_N4",
            itti_n4_failure_indication->get_msg_name());
        int ret = itti_inst->send_msg(itti_n4_failure_indication);
        if (RETURNok != ret) {
          Logger::smf_app().error(
              "Could not send ITTI message %s to task TASK_SMF_N4",
              itti_n4_failure_indication->get_msg_name());
          return;
        }
      }
    } break;

    default: {
      Logger::smf_app().warn(
          "Unknown procedure type %d", (int) m.procedure_type);
    }
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(itti_sbi_create_sm_context_response& m) {
  Logger::smf_app().debug(
      "PDU Session Create SM Context: Set promise with ID %d to ready", m.pid);

  nlohmann::json response_message_json = {};
  m.res.to_json(response_message_json);

  make_future_ready(response_message_json, m.pid);
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(itti_sbi_update_sm_context_response& m) {
  Logger::smf_app().debug(
      "PDU Session Update SM Context: Set promise with ID %d to ready", m.pid);
  nlohmann::json response_message_json = {};
  m.res.to_json(response_message_json);
  make_future_ready(response_message_json, m.pid);
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(itti_sbi_release_sm_context_response& m) {
  Logger::smf_app().debug(
      "PDU Session Release SM Context: Set promise with ID %d to ready", m.pid);
  nlohmann::json response_message_json = {};
  m.res.to_json(response_message_json);
  make_future_ready(response_message_json, m.pid);
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(itti_sbi_register_nf_instance_response& r) {
  Logger::smf_app().debug("Handle NF Instance Registration response");

  if ((r.http_response_code == http_status_code::CREATED) or
      (r.http_response_code == http_status_code::OK)) {
    nf_instance_profile = r.profile;
    // Set heartbeat timer
    Logger::smf_app().debug(
        "Set value of NRF Heartbeat timer to %d",
        r.profile.get_nf_heartBeat_timer());
    timer_nrf_heartbeat = itti_inst->timer_setup(
        r.profile.get_nf_heartBeat_timer(), 0, TASK_SMF_APP,
        TASK_SMF_APP_TIMEOUT_NRF_HEARTBEAT,
        0);  // TODO arg2_user
  } else {
    // Set timer to try again with NF Registration
    itti_inst->timer_setup(
        5, 0, TASK_SMF_APP, TASK_SMF_APP_TIMEOUT_NRF_REGISTRATION,
        0);  // TODO arg2_user
  }

  /*  //Set timer to send NF Deregistration (for testing purpose)
    itti_inst->timer_setup(50, 0,
                               TASK_SMF_APP,
    TASK_SMF_APP_TIMEOUT_NRF_DEREGISTRATION, 0);  // TODO arg2_user
  */
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(itti_sbi_update_nf_instance_response& u) {
  Logger::smf_app().debug("NF Update NF response");

  if ((u.http_response_code == oai::common::sbi::http_status_code::OK) or
      (u.http_response_code ==
       oai::common::sbi::http_status_code::NO_CONTENT)) {
    Logger::smf_app().debug("SMF has successfully registered to NRF.");
    Logger::smf_app().debug(
        "Set NRF Heartbeat timer (%d)",
        nf_instance_profile.get_nf_heartBeat_timer());

    timer_nrf_heartbeat = itti_inst->timer_setup(
        nf_instance_profile.get_nf_heartBeat_timer(), 0, TASK_SMF_APP,
        TASK_SMF_APP_TIMEOUT_NRF_HEARTBEAT, 0);  // TODO arg2_user

  } else {
    Logger::smf_app().warn(
        "Issue when updating NF instance (NF Instance Update), try "
        "again ...");
    register_to_nrf();
    trigger_upf_status_notification_subscribe();
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(
    itti_sbi_subscribe_upf_status_notify_response& r) {
  Logger::smf_app().debug("NFSubscribeNotify response");

  if (r.http_response_code != http_status_code::CREATED) {
    // Set timer to try again with subscribe NF status notify
    itti_inst->timer_setup(
        5, 0, TASK_SMF_APP, TASK_SMF_APP_TIMEOUT_NRF_NF_SUBSCRIBE_NOTIFY,
        0);  // TODO arg2_user
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(
    itti_sbi_subscribe_sdm_subscriptions_response& response) {
  Logger::smf_app().debug("Process SDM Subscription response");

  uint32_t response_code = oai::common::sbi::http_status_code::NO_RESPONSE;
  if (response.response_data.find(oai::http::kSbiResponseHttpResponseCode) !=
      response.response_data.end()) {
    response_code =
        response.response_data[oai::http::kSbiResponseHttpResponseCode]
            .get<int>();
  }

  if (response_code == oai::common::sbi::http_status_code::CREATED) {
    std::string subscription_id     = {};
    std::shared_ptr<smf_context> sc = {};
    if (is_supi_2_smf_context(response.supi)) {
      sc = supi_2_smf_context(response.supi);
      // Store location
      if (response.response_data.find(oai::http::kSbiResponseHeaderLocation) !=
          response.response_data.end()) {
        std::string sub_location =
            response.response_data[oai::http::kSbiResponseHeaderLocation]
                .get<std::string>();
        // Get Subscription ID from the location
        // Location's format:
        // {apiRoot}/nudm-sdm/<apiVersion>/{ueId}/sdm-subscriptions/{subscriptionId}
        std::vector<std::string> split_result;
        boost::split(split_result, sub_location, boost::is_any_of("/"));
        if (split_result.size() < 6) {
          Logger::smf_app().warn("Location is not valid");
        } else {
          subscription_id = split_result[split_result.size() - 1];
        }
      }

      // Store: SDM Subscription data
      try {
        oai::_3gpp::model::SdmSubscription sdm_subscription = {};
        from_json(
            response.response_data[oai::http::kSbiResponseJsonData],
            sdm_subscription);
        sdm_subscription.setSubscriptionId(subscription_id);
        std::shared_ptr<oai::_3gpp::model::SdmSubscription>
            sdm_subscription_ptr =
                std::make_shared<oai::_3gpp::model::SdmSubscription>(
                    sdm_subscription);

        std::string key = {};
        get_dnn_snssai_key(
            sdm_subscription.getDnn(), sdm_subscription.getSingleNssai(), key);
        sc->add_sdm_subscription(key, sdm_subscription_ptr);
      } catch (std::exception& e) {
        Logger::smf_app().warn("Could not parse SdmSubscription from JSON");
      }
    }

  } else {
    Logger::smf_app().debug("SMF has failed to subscribe to UDM.");
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_itti_msg(itti_sbi_discover_upf_response& response) {
  Logger::smf_app().debug("Process UPF Discovery response");

  uint32_t response_code = oai::common::sbi::http_status_code::NO_RESPONSE;
  if (response.response_data.find(oai::http::kSbiResponseHttpResponseCode) !=
      response.response_data.end()) {
    response_code =
        response.response_data[oai::http::kSbiResponseHttpResponseCode]
            .get<int>();
  }

  std::string upf_addr = {};
  if (response_code == oai::common::sbi::http_status_code::OK) {
    try {
      oai::_3gpp::model::SearchResult search_result = {};
      from_json(
          response.response_data[oai::http::kSbiResponseJsonData],
          search_result);

      std::vector<oai::_3gpp::model::NFProfile> nf_instances =
          search_result.getNfInstances();
      for (auto const& it : nf_instances) {
        process_upf_profile(it);
      }

    } catch (std::exception& e) {
      Logger::smf_app().warn("Could not parse SearchResult from JSON");
    }

  } else {
    Logger::smf_app().debug(
        "SMF has failed to get the list available UPFs from NRF.");
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_pdu_session_create_sm_context_request(
    std::shared_ptr<itti_sbi_create_sm_context_request> smreq) {
  Logger::smf_app().info(
      "Handle a PDU Session Create SM Context Request from an AMF (HTTP "
      "version %d)",
      smreq->http_version);
  // Handle PDU Session Create SM Context Request (Section 4.3.2@3GPP TS 23.502)
  std::string n1_sm_message           = {};
  std::string n1_sm_message_hex       = {};
  uint8_t cause_n1                    = {k5gsmCauseUnknown};
  pdu_session_type_t pdu_session_type = {};
  pdu_session_type.pdu_session_type   = PDU_SESSION_TYPE_E_IPV4;
  auto nas_message                    = std::make_shared<Nas5gsmMessage>();

  // Step 1. Decode NAS and get the necessary information
  int decoded_size = smf_n1::get_instance().decode_n1_sm_container(
      nas_message, smreq->req.get_n1_sm_message());
  // Failed to decode, send reply to AMF with PDU Session Establishment Reject
  if (decoded_size == KEncodeDecodeError) {
    Logger::smf_app().warn("N1 SM container cannot be decoded correctly!");
    reply_with_pdu_session_establishment_reject(
        smreq->req, n1_sm_message, k5gsmCauseSemanticallyIncorrectMessage,
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N1_SM_ERROR,
        smreq->pid);
    return;
  }
  // Get necessary info from NAS
  xgpp_conv::sm_context_request_from_nas(nas_message, smreq->req);

  pdu_session_type.pdu_session_type = smreq->req.get_pdu_session_type();

  // Support IPv4/IPv4v6 and Ethernet for now
  if (pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_IPV6) {
    cause_n1 = k5gsmCausePduSessionTypeIpv4OnlyAllowed;
  } else if (
      pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_UNSTRUCTURED) {
    cause_n1 = k5gsmCauseUnknownPduSessionType;
  }

  if ((pdu_session_type.pdu_session_type != PDU_SESSION_TYPE_E_IPV4) and
      (pdu_session_type.pdu_session_type != PDU_SESSION_TYPE_E_IPV4V6) and
      (pdu_session_type.pdu_session_type != PDU_SESSION_TYPE_E_ETHERNET)) {
    // PDU Session Establishment Reject
    reply_with_pdu_session_establishment_reject(
        smreq->req, n1_sm_message, cause_n1, http_status_code::FORBIDDEN,
        PDU_SESSION_APPLICATION_ERROR_PDUTYPE_DENIED, smreq->pid);
    return;
  }

  // Get SUPI, SNSSAI
  std::string supi                       = smreq->req.get_supi();
  snssai_t snssai                        = smreq->req.get_snssai();
  oai::_3gpp::model::Snssai snssai_model = {};
  xgpp_conv::snssai_to_model(snssai, snssai_model);

  Logger::smf_app().info(
      "Handle a PDU Session Create SM Context Request message from AMF, "
      "SUPI %s, SNSSAI %s",
      supi, snssai_model.to_string(0));

  // Step 2. Verify Procedure transaction id, pdu session id, message type,
  // request type, etc.
  // Check PTI
  procedure_transaction_id_t pti = {
      .procedure_transaction_id =
          nas_message->GetHeader().GetProcedureTransactionIdentity()};
  if ((pti.procedure_transaction_id ==
       PROCEDURE_TRANSACTION_IDENTITY_UNASSIGNED) ||
      (pti.procedure_transaction_id > PROCEDURE_TRANSACTION_IDENTITY_LAST)) {
    Logger::smf_app().warn(
        "Invalid PTI value (PTI = %d)", pti.procedure_transaction_id);
    // PDU Session Establishment Reject including cause "#81 Invalid PTI value"
    // (section 7.3.1 @3GPP TS 24.501)
    reply_with_pdu_session_establishment_reject(
        smreq->req, n1_sm_message, k5gsmCauseInvalidPtiValue,
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N1_SM_ERROR,
        smreq->pid);
    return;
  }

  // Check PDU Session ID
  pdu_session_id_t pdu_session_id =
      nas_message->GetHeader().GetPduSessionIdentity();

  if ((pdu_session_id == PDU_SESSION_IDENTITY_UNASSIGNED) ||
      (pdu_session_id > PDU_SESSION_IDENTITY_LAST)) {
    Logger::smf_app().warn("Invalid PDU Session ID value (%d)", pdu_session_id);
    // section 7.3.2@3GPP TS 24.501; NAS N1 SM message: ignore the message
    // trigger to send reply to AMF
    trigger_http_response(
        http_status_code::NOT_ACCEPTABLE, smreq->pid,
        N11_SESSION_CREATE_SM_CONTEXT_RESPONSE);
    return;
  }

  // Check Message Type
  uint8_t message_type = nas_message->GetHeader().GetMessageType();
  if (message_type != kPduSessionEstablishmentRequest) {
    Logger::smf_app().warn(
        "Invalid Message Type (Message Type = %d)", message_type);
    // PDU Session Establishment Reject
    //(24.501 (section 7.4)) implementation dependent->do similar to UE:
    // response with a 5GSM STATUS message including cause "#98 message type not
    // compatible with protocol state."
    reply_with_pdu_session_establishment_reject(
        smreq->req, n1_sm_message,
        k5gsmCauseMessageTypeNotCompatibleWithTheProtocolState,
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N1_SM_ERROR,
        smreq->pid);
    return;
  }

  // Check Request Type
  std::string request_type = smreq->req.get_request_type();
  if (request_type.empty()) {
    Logger::smf_app().warn(
        "Request Type is not provided, set to INITIAL_REQUEST");
    request_type = "INITIAL_REQUEST";
  }

  if (request_type.compare("INITIAL_REQUEST") !=
      0) {  // TODO: avoid using direclty hard-coded value
    Logger::smf_app().warn(
        "Invalid Request Type (Request Type = %s)", request_type.c_str());
    //"Existing PDU Session", AMF should use PDUSession_UpdateSMContext instead
    //(see step 3, section 4.3.2.2.1 @ 3GPP TS 23.502 v16.0.0) ignore the
    // message
    return;
  }

  // If no DNN information from UE, set to the default value
  std::string dnn = smreq->req.get_dnn();
  if (dnn.length() == 0) {
    dnn = smf_cfg->get_default_dnn();
  }

  // TODO: For the moment, not support PDU session authentication and
  // authorization by the external DN

  // Step 3. check if the DNN requested is valid
  std::string nd_dnn = {};
  if (dotted_to_string(dnn, nd_dnn)) dnn = nd_dnn;
  // Update DNN
  smreq->req.set_dnn(dnn);
  if (not smf_cfg->is_dotted_dnn_handled(dnn, pdu_session_type)) {
    // Not a valid request...
    Logger::smf_app().warn(
        "Received a PDU Session Create SM Context Request: unknown requested "
        "DNN %s, ignore message!",
        dnn.c_str());
    // PDU Session Establishment Reject
    reply_with_pdu_session_establishment_reject(
        smreq->req, n1_sm_message, k5gsmCauseMissingOrUnknownDnn,
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_DNN_DENIED,
        smreq->pid);
    return;
  }

  // Step 4. Create a context for this supi if not existed, otherwise update
  std::shared_ptr<smf_context> sc = {};
  if (is_supi_2_smf_context(supi)) {
    Logger::smf_app().debug("Update SMF context with SUPI %s", supi);
    sc = supi_2_smf_context(supi);
    sc->set_supi(supi);
  } else {
    Logger::smf_app().debug("Create a new SMF context with SUPI %s", supi);
    sc = std::make_shared<smf_context>();
    sc->set_supi(supi);
    set_supi_2_smf_context(supi, sc);
    sc->set_plmn(smreq->req.get_plmn());  // PLMN
  }

  // Step 5. If colliding with an existing SM context (session is already
  // existed and request type is INITIAL_REQUEST). Release the stale session
  // resources before removing the local context and creating a new one.
  std::vector<scid_t> stale_scids = scids_2_smf_context(supi, pdu_session_id);
  // A session released by UE-initiated deregistration has no SM context
  // reference any more, but its (cleared) object is still in the context:
  // replace it too, or the new session would reuse it with the
  // resources_deallocated latch set and never return its UE IP
  std::shared_ptr<smf_pdu_session> stale_session = {};
  const bool has_stale_session =
      sc->find_pdu_session(pdu_session_id, stale_session) && stale_session;
  if ((has_stale_session || !stale_scids.empty()) &&
      (request_type.compare("INITIAL_REQUEST") == 0)) {
    if (has_stale_session) {
      send_n4_session_deletion_for_stale_session(stale_session);
      stale_session->deallocate_ressources(stale_session->get_dnn());
    }

    // The stale SM context references must not resolve to the new session,
    // or a release on them (e.g. from a stale AMF context) releases it
    for (const auto& stale_scid : stale_scids) {
      remove_scid_2_smf_context(stale_scid);
    }
    sc->remove_pdu_session(pdu_session_id);
    Logger::smf_app().warn(
        "PDU Session already existed (SUPI %s, PDU Session ID %d), replaced "
        "stale session",
        supi, pdu_session_id);
  }

  // Step 6. Retrieve Session Management Subscription data from UDM if not
  // available (step 4, section 4.3.2 3GPP TS 23.502)
  std::string dnn_selection_mode = smreq->req.get_dnn_selection_mode();
  // If the Session Management Subscription data is not available, get from
  // configuration file or UDM
  if (!smreq->req.get_h_smf_uri().empty()) {
    // Home-routed: the H-SMF retrieves the subscription and authorizes the
    // PDU session, the V-SMF uses what the H-SMF returns
    Logger::smf_app().info(
        "Home-routed PDU session (H-SMF %s), SUPI %s, DNN %s",
        smreq->req.get_h_smf_uri().c_str(), supi.c_str(), dnn.c_str());
  } else if (not sc->is_dnn_snssai_subscription_data(dnn, snssai)) {
    Logger::smf_app().debug(
        "The Session Management Subscription data is not available");
    auto subscription =
        std::make_shared<session_management_subscription>(snssai);

    if (not use_local_configuration_subscription_data(dnn_selection_mode)) {
      Logger::smf_app().debug(
          "Retrieve Session Management Subscription data from the UDM");
      plmn_t plmn = {};
      sc->get_plmn(plmn);
      if (get_sm_data(supi, dnn, snssai, subscription, plmn)) {
        // Update dnn_context with subscription info
        sc->insert_dnn_subscription(snssai, dnn, subscription);
      } else {
        // Cannot retrieve information from UDM, reject PDU session
        // establishment
        Logger::smf_app().warn(
            "Received a PDU Session Create SM Context Request, couldn't "
            "retrieve the Session Management Subscription from UDM, ignore the "
            "message!");
        // PDU Session Establishment Reject
        reply_with_pdu_session_establishment_reject(
            smreq->req, n1_sm_message,
            k5gsmCauseUserAuthenticationOrAuthorizationFailed,
            http_status_code::FORBIDDEN,
            PDU_SESSION_APPLICATION_ERROR_SUBSCRIPTION_DENIED, smreq->pid);
        return;
      }

      // Subscribe to be notified when this subscription data is modified
      // using Nudm_SDM_Subscribe
      subscribe_sdm_subscriptions(supi, dnn, snssai, plmn);

    } else {
      // Use local configuration
      Logger::smf_app().debug(
          "Retrieve Session Management Subscription data from local "
          "configuration");
      if (get_session_management_subscription_data(
              supi, dnn, snssai, subscription)) {
        // update dnn_context with subscription info
        sc->insert_dnn_subscription(snssai, dnn, subscription);
      } else {
        // Cannot get subscription info from the local configuration, reject PDU
        // session establishment
        Logger::smf_app().warn(
            "Received a PDU Session Create SM Context Request, couldn't "
            "retrieve the Session Management Subscription from the local "
            "configuration, ignore the "
            "message!");
        // PDU Session Establishment Reject
        reply_with_pdu_session_establishment_reject(
            smreq->req, n1_sm_message,
            k5gsmCauseUserAuthenticationOrAuthorizationFailed,
            http_status_code::FORBIDDEN,
            PDU_SESSION_APPLICATION_ERROR_SUBSCRIPTION_DENIED, smreq->pid);
        return;
      }
    }
  }

  // Step 8. Generate a SMF context Id and store the corresponding information
  // in a map (SM_Context_ID, (supi, pdu_session_id))
  scid_t scid         = generate_smf_context_ref();
  auto scf            = std::make_shared<smf_context_ref>();
  scf->supi           = supi;
  scf->pdu_session_id = pdu_session_id;
  set_scid_2_smf_context(scid, scf);
  smreq->set_scid(scid);

  Logger::smf_app().debug("Generated a SMF Context ID " SCID_FMT " ", scid);

  // Step 9. Let the context handle the message
  sc->handle_pdu_session_create_sm_context_request(smreq);
}

//------------------------------------------------------------------------------
void smf_app::handle_pdu_session_update_sm_context_request(
    std::shared_ptr<itti_sbi_update_sm_context_request> smreq) {
  // Handle PDU Session Update SM Context Request (section 4.3.2@3GPP TS 23.502)
  Logger::smf_app().info(
      "Handle a PDU Session Update SM Context Request (HTTP "
      "version %d)",
      smreq->http_version);

  // Step 1. Get SUPI, PDU Session ID from sm_context
  // SM Context ID - uint32_t in our case
  scid_t scid = {};
  try {
    scid = std::stoi(smreq->scid);
  } catch (const std::exception& err) {
    Logger::smf_app().warn(
        "Received a PDU Session Update SM Context Request, couldn't retrieve "
        "the corresponding SMF context, ignore message!");
    // Trigger to send reply to AMF
    trigger_update_context_error_response(
        http_status_code::NOT_FOUND,
        PDU_SESSION_APPLICATION_ERROR_CONTEXT_NOT_FOUND, smreq->pid);

    return;
  }

  std::shared_ptr<smf_context_ref> scf = {};

  if (is_scid_2_smf_context(scid)) {
    scf = scid_2_smf_context(scid);
  } else {
    Logger::smf_app().warn(
        "SM Context associated with this id " SCID_FMT " does not exit!", scid);
    // Trigger to send reply to AMF
    trigger_update_context_error_response(
        http_status_code::NOT_FOUND,
        PDU_SESSION_APPLICATION_ERROR_CONTEXT_NOT_FOUND, smreq->pid);
    return;
  }

  // Step 3. Find the smf context
  std::shared_ptr<smf_context> sc = {};
  if (is_supi_2_smf_context(scf.get()->supi)) {
    sc = supi_2_smf_context(scf.get()->supi);
    Logger::smf_app().debug(
        "Retrieve SMF context with SUPI %s", scf.get()->supi);
  } else {
    // Send PDUSession_SMUpdateContext Response to AMF
    Logger::smf_app().warn(
        "Received PDU Session Update SM Context Request with SUPI %s, couldn't "
        "retrieve the corresponding SMF context, ignore message!",
        scf.get()->supi);
    // Trigger to send reply to AMF
    trigger_update_context_error_response(
        http_status_code::NOT_FOUND,
        PDU_SESSION_APPLICATION_ERROR_CONTEXT_NOT_FOUND, smreq->pid);

    return;
  }

  // Get PDU Session
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!sc.get()->find_pdu_session(scf.get()->pdu_session_id, sp)) {
    Logger::smf_app().warn(
        "Received PDU Session Update SM Context Request, couldn't retrieve "
        "the corresponding SMF context, ignore message!");
    // Trigger to send reply to AMF
    trigger_update_context_error_response(
        http_status_code::NOT_FOUND,
        PDU_SESSION_APPLICATION_ERROR_CONTEXT_NOT_FOUND, smreq->pid);
    return;
  }

  // Step 4. Store SUPI, DNN, NSSAI in itti_sbi_update_sm_context_request to be
  // processed later on
  smreq->req.set_supi(scf.get()->supi);
  smreq->req.set_pdu_session_id(scf.get()->pdu_session_id);
  smreq->req.set_dnn(sp.get()->get_dnn());
  smreq->req.set_snssai(sp.get()->get_snssai());

  // Step 5. Verify AMF??

  // Step 6. Update targetServingNfId if available (for N2 Handover with AMF
  // change)
  if (smreq.get()->req.target_serving_nf_id_is_set()) {
    std::string target_amf = smreq.get()->req.get_target_serving_nf_id();
    sc.get()->set_target_amf(target_amf);
  }

  // Step 7. Handle the message in smf_context
  if (!sc.get()->handle_pdu_session_update_sm_context_request(smreq)) {
    Logger::smf_app().warn(
        "Received PDU Session Update SM Context Request, couldn't process!");
    // trigger to send reply to AMF
    trigger_update_context_error_response(
        http_status_code::INTERNAL_SERVER_ERROR,
        PDU_SESSION_APPLICATION_ERROR_NETWORK_FAILURE, smreq->pid);
  }
  return;
}
//------------------------------------------------------------------------------
void smf_app::handle_pdu_session_release_sm_context_request(
    std::shared_ptr<itti_sbi_release_sm_context_request> smreq) {
  Logger::smf_app().info(
      "Handle a PDU Session Release SM Context Request from an AMF");

  // Step 1. Get SUPI, PDU Session ID from sm_context
  // SM Context ID - uint32_t in our case
  scid_t scid = {};
  try {
    scid = std::stoi(smreq->scid);
  } catch (const std::exception& err) {
    Logger::smf_app().warn(
        "Received a PDU Session Release SM Context Request, couldn't retrieve "
        "the corresponding SMF context, ignore message!");
    // trigger to send reply to AMF
    trigger_http_response(
        http_status_code::NOT_FOUND, smreq->pid,
        N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE);
    return;
  }

  std::shared_ptr<smf_context_ref> scf = {};

  if (is_scid_2_smf_context(scid)) {
    scf = scid_2_smf_context(scid);
  } else {
    Logger::smf_app().warn(
        "Context associated with this id " SCID_FMT " does not exit!", scid);
    // trigger to send reply to AMF
    trigger_http_response(
        http_status_code::NOT_FOUND, smreq->pid,
        N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE);
    return;
  }

  // Step 2. store SUPI, PDU Session ID in itti_sbi_update_sm_context_request to
  // be processed later on
  smreq->req.set_supi(scf.get()->supi);
  smreq->req.set_pdu_session_id(scf.get()->pdu_session_id);

  // Step 2. find the smf context
  std::shared_ptr<smf_context> sc = {};
  if (is_supi_2_smf_context(scf.get()->supi)) {
    sc = supi_2_smf_context(scf.get()->supi);
    Logger::smf_app().debug(
        "Retrieve SMF context with SUPI %s", scf.get()->supi);
  } else {
    // send PDUSession_SMReleaseContext Response to AMF
    Logger::smf_app().warn(
        "Received PDU Session Release SM Context Request with SUPI %s, "
        "couldn't retrieve the corresponding SMF context, ignore message!",
        scf.get()->supi);
    // trigger to send reply to AMF
    trigger_http_response(
        http_status_code::NOT_FOUND, smreq->pid,
        N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE);
    return;
  }

  // Find PDU Session Context
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!sc.get()->find_pdu_session(scf.get()->pdu_session_id, sp)) {
    Logger::smf_app().warn(
        "Received PDU Session Release SM Context Request, couldn't retrieve "
        "the corresponding SMF context, ignore message!");
    // trigger to send reply to AMF
    trigger_http_response(
        http_status_code::NOT_FOUND, smreq->pid,
        N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE);
    return;
  }

  // Store DNN, SNSSSAI
  smreq->req.set_dnn(sp.get()->get_dnn());
  smreq->req.set_snssai(sp.get()->get_snssai());

  // Step 3. handle the message in smf_context
  sc.get()->handle_pdu_session_release_sm_context_request(smreq);
}

//------------------------------------------------------------------------------
void smf_app::handle_nsmf_pdu_session_create(
    const nlohmann::json& create_data, uint32_t promise_id) {
  auto reply_error = [&](uint32_t http_code, const std::string& cause) {
    Logger::smf_app().warn(
        "Reject Nsmf_PDUSession_Create from V-SMF: %s", cause.c_str());
    nlohmann::json reply;
    reply["http_code"]   = http_code;
    reply["json_format"] = "application/problem+json";
    reply["json_data"]   = {{"status", http_code}, {"cause", cause}};
    make_future_ready(reply, promise_id);
  };

  auto smreq = std::make_shared<itti_sbi_create_sm_context_request>(
      TASK_SMF_SBI, TASK_SMF_APP, promise_id);
  smreq->http_version             = 2;
  std::string supi                = {};
  std::string dnn                 = {};
  snssai_t snssai                 = {};
  plmn_t serving                  = {};
  pfcp::fteid_t vcn_tunnel        = {};
  pdu_session_id_t pdu_session_id = 0;
  try {
    supi           = create_data.at("supi").get<std::string>();
    pdu_session_id = create_data.at("pduSessionId").get<int>();
    dnn            = create_data.at("dnn").get<std::string>();
    snssai.sst     = create_data.at("sNssai").at("sst").get<int>();
    snssai.sd      = create_data.at("sNssai").value("sd", "");
    serving.mcc = create_data.at("servingNetwork").at("mcc").get<std::string>();
    serving.mnc = create_data.at("servingNetwork").at("mnc").get<std::string>();
    const auto& vcn = create_data.at("vcnTunnelInfo");
    vcn_tunnel.v4   = 1;
    vcn_tunnel.ipv4_address =
        conv::fromString(vcn.at("ipv4Addr").get<std::string>());
    vcn_tunnel.teid =
        std::stoul(vcn.at("gtpTeid").get<std::string>(), nullptr, 16);
  } catch (const std::exception& e) {
    Logger::smf_app().warn("Invalid PduSessionCreateData: %s", e.what());
    reply_error(http_status_code::BAD_REQUEST, "INVALID_MSG_FORMAT");
    return;
  }
  if ((pdu_session_id == PDU_SESSION_IDENTITY_UNASSIGNED) ||
      (pdu_session_id > PDU_SESSION_IDENTITY_LAST)) {
    reply_error(http_status_code::BAD_REQUEST, "INVALID_MSG_FORMAT");
    return;
  }
  Logger::smf_app().info(
      "Handle Nsmf_PDUSession_Create from V-SMF (home-routed PDU session), "
      "SUPI %s, PDU Session ID %d, DNN %s, serving PLMN %s%s, V-UPF N9 TEID "
      "0x%X IP %s",
      supi.c_str(), pdu_session_id, dnn.c_str(), serving.mcc.c_str(),
      serving.mnc.c_str(), vcn_tunnel.teid,
      conv::toString(vcn_tunnel.ipv4_address).c_str());

  // Only UEs roaming in a partner network are served this way
  bool partner = false;
  for (const auto& p : smf_cfg->roaming_partners)
    partner |= p.mcc == serving.mcc && p.mnc == serving.mnc;
  if (!smf_cfg->roaming_enabled || !partner) {
    reply_error(http_status_code::FORBIDDEN, "ROAMING_NOT_ALLOWED");
    return;
  }

  std::string nd_dnn = {};
  if (dotted_to_string(dnn, nd_dnn)) dnn = nd_dnn;
  pdu_session_type_t pdu_session_type = {};
  pdu_session_type.pdu_session_type   = PDU_SESSION_TYPE_E_IPV4;
  if (not smf_cfg->is_dotted_dnn_handled(dnn, pdu_session_type)) {
    reply_error(http_status_code::FORBIDDEN, "DNN_DENIED");
    return;
  }

  smreq->req.set_supi(supi);
  smreq->req.set_pdu_session_id(pdu_session_id);
  smreq->req.set_dnn(dnn);
  smreq->req.set_snssai(snssai);
  smreq->req.set_plmn(serving);
  smreq->req.set_request_type("INITIAL_REQUEST");
  smreq->req.set_an_type("3GPP_ACCESS");
  smreq->req.set_pdu_session_type(PDU_SESSION_TYPE_E_IPV4);
  smreq->req.set_vcn_tunnel(vcn_tunnel);

  // SMF context, as for a Create SM Context Request
  std::shared_ptr<smf_context> sc = {};
  if (is_supi_2_smf_context(supi)) {
    sc = supi_2_smf_context(supi);
  } else {
    sc = std::make_shared<smf_context>();
    sc->set_supi(supi);
    set_supi_2_smf_context(supi, sc);
  }
  // The serving PLMN is the VPLMN, e.g. for the UDM registration
  sc->set_plmn(serving);
  // Replace a stale session and its SM context references, as for a Create SM
  // Context Request
  const std::vector<scid_t> stale_scids =
      scids_2_smf_context(supi, pdu_session_id);
  std::shared_ptr<smf_pdu_session> stale_session = {};
  const bool has_stale_session =
      sc->find_pdu_session(pdu_session_id, stale_session) && stale_session;
  if (has_stale_session || !stale_scids.empty()) {
    if (has_stale_session) {
      send_n4_session_deletion_for_stale_session(stale_session);
      stale_session->deallocate_ressources(stale_session->get_dnn());
    }
    for (const auto& stale_scid : stale_scids) {
      remove_scid_2_smf_context(stale_scid);
    }
    sc->remove_pdu_session(pdu_session_id);
    Logger::smf_app().warn(
        "PDU Session already existed (SUPI %s, PDU Session ID %d), replaced "
        "stale session",
        supi, pdu_session_id);
  }

  // The H-SMF retrieves the Session Management Subscription data from the UDM
  if (not sc->is_dnn_snssai_subscription_data(dnn, snssai)) {
    auto subscription =
        std::make_shared<session_management_subscription>(snssai);
    if (!get_sm_data(supi, dnn, snssai, subscription, serving)) {
      reply_error(http_status_code::FORBIDDEN, "SUBSCRIPTION_DENIED");
      return;
    }
    sc->insert_dnn_subscription(snssai, dnn, subscription);
    subscribe_sdm_subscriptions(supi, dnn, snssai, serving);
  }

  scid_t scid         = generate_smf_context_ref();
  auto scf            = std::make_shared<smf_context_ref>();
  scf->supi           = supi;
  scf->pdu_session_id = pdu_session_id;
  set_scid_2_smf_context(scid, scf);
  smreq->set_scid(scid);

  sc->handle_pdu_session_create_sm_context_request(smreq);
}

//------------------------------------------------------------------------------
void smf_app::handle_nsmf_pdu_session_release(
    const std::string& pdu_session_ref, uint32_t promise_id) {
  Logger::smf_app().info(
      "Handle Nsmf_PDUSession_Release from V-SMF, PDU session %s",
      pdu_session_ref.c_str());
  // Only resources created over N16 can be released over N16
  scid_t scid                         = 0;
  std::shared_ptr<smf_pdu_session> sp = {};
  try {
    scid = std::stoul(pdu_session_ref);
  } catch (const std::exception&) {
  }
  if (scid != 0 && is_scid_2_smf_context(scid)) {
    auto scf = scid_2_smf_context(scid);
    if (is_supi_2_smf_context(scf->supi))
      supi_2_smf_context(scf->supi)->find_pdu_session(scf->pdu_session_id, sp);
  }
  if (!sp || !sp->home_routed || !sp->home_routed->anchor) {
    trigger_http_response(
        http_status_code::NOT_FOUND, promise_id,
        N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE);
    return;
  }
  auto smreq = std::make_shared<itti_sbi_release_sm_context_request>(
      TASK_SMF_SBI, TASK_SMF_APP, promise_id, pdu_session_ref);
  smreq->http_version = 2;
  handle_pdu_session_release_sm_context_request(smreq);
}

//------------------------------------------------------------------------------
void smf_app::trigger_pdu_session_modification(
    const std::string& supi, const std::string& dnn,
    const pdu_session_id_t pdu_session_id, const snssai_t& snssai,
    const pfcp::qfi_t& qfi, const uint8_t& http_version) {
  // SMF-requested session modification, see section 4.3.3.2@3GPP TS 23.502
  // The SMF may decide to modify PDU Session. This procedure also may be
  // triggered based on locally configured policy or triggered from the (R)AN
  // (see clause 4.2.6 and clause 4.9.1).  It may also be triggered if the UP
  // connection is activated (as described in Service Request procedure) and the
  // SMF has marked that the status of one or more QoS Flows are deleted in the
  // 5GC but not synchronized with  the UE yet.

  std::shared_ptr<itti_nx_trigger_pdu_session_modification> itti_msg =
      std::make_shared<itti_nx_trigger_pdu_session_modification>(
          TASK_SMF_APP, TASK_SMF_SBI);
  itti_msg->http_version = http_version;

  // step 1. collect the necessary information
  itti_msg->msg.set_supi(supi);
  itti_msg->msg.set_dnn(dnn);
  itti_msg->msg.set_pdu_session_id(pdu_session_id);
  itti_msg->msg.set_snssai(snssai);
  itti_msg->msg.add_qfi(qfi);

  // Step 2. find the SMF Context
  std::shared_ptr<smf_context> sc = {};

  if (is_supi_2_smf_context(supi)) {
    sc = supi_2_smf_context(supi);
    Logger::smf_app().debug("Retrieve SMF context with SUPI %s", supi);
  } else {
    Logger::smf_app().debug("SMF context with SUPI %s does not exist", supi);
    return;
  }

  // handle the message in smf_context
  sc.get()->handle_pdu_session_modification_network_requested(itti_msg);
}

//------------------------------------------------------------------------------
evsub_id_t smf_app::handle_event_exposure_subscription(
    std::shared_ptr<itti_sbi_event_exposure_request> msg) {
  Logger::smf_app().info(
      "Handle an Event Exposure Subscription Request from a NF (HTTP version "
      "%d)",
      msg->http_version);

  // Generate a subscription ID Id and store the corresponding information in a
  // map (subscription id, info)
  evsub_id_t evsub_id = generate_ev_subscription_id();

  std::shared_ptr<smf_subscription> ss =
      std::shared_ptr<smf_subscription>(new smf_subscription());
  ss.get()->sub_id = evsub_id;
  if (msg->event_exposure.is_supi_is_set()) {
    ss.get()->supi = msg->event_exposure.get_supi();
  }
  ss.get()->notif_id  = msg->event_exposure.get_notif_id();
  ss.get()->notif_uri = msg->event_exposure.get_notif_uri();

  std::vector<event_subscription_t> event_subscriptions =
      msg->event_exposure.get_event_subs();
  // store subscription
  for (auto i : event_subscriptions) {
    ss.get()->ev_type = i.smf_event;
    add_event_subscription(evsub_id, i.smf_event, ss);
  }
  return evsub_id;
}

//------------------------------------------------------------------------------
bool smf_app::handle_nf_status_notification(
    std::shared_ptr<itti_sbi_notification_data>& msg,
    oai::_3gpp::model::ProblemDetails& problem_details, uint8_t& http_code) {
  Logger::smf_app().info(
      "Handle a NF status notification from NRF (HTTP version "
      "%d)",
      msg->http_version);

  NotificationData notification = msg->notification_msg;

  switch (notification.getEvent().getEnumValue()) {
    case NotificationEventType_anyOf::eNotificationEventType_anyOf::
        INVALID_VALUE_OPENAPI_GENERATED:
      Logger::smf_app().warn(
          "Invalid value in NF status notification from NRF");
      return false;
    case NotificationEventType_anyOf::eNotificationEventType_anyOf::
        REGISTERED: {
      // TODO also update NFProfile in SMF, this should also be an ENUM
      NFProfile profile = notification.getNfProfile();
      return process_upf_profile(profile);
    }
    case NotificationEventType_anyOf::eNotificationEventType_anyOf::
        DEREGISTERED:
      // TODO support this case
      Logger::smf_app().error(
          "Received NF status de-registration, this is not yet supported");
      return false;
    case NotificationEventType_anyOf::eNotificationEventType_anyOf::
        PROFILE_CHANGED:
      Logger::smf_app().error(
          "Received NF status profile change, this is not yet supported");
      return false;
  }
  return false;
}

//------------------------------------------------------------------------------
void smf_app::handle_sbi_get_configuration(
    std::shared_ptr<itti_sbi_smf_configuration>& itti_msg) {
  Logger::smf_app().info(
      "Handle an SBI SMFConfiguration from a NF (HTTP version "
      "%d)",
      itti_msg->http_version);

  // Process the request and trigger the response from SMF API Server
  nlohmann::json response_data = {};
  response_data["content"]     = {};
  if (read_smf_configuration(response_data["content"])) {
    Logger::smf_app().debug(
        "SMF configuration:\n %s", response_data["content"].dump().c_str());
    response_data[oai::http::kSbiResponseHttpResponseCode] =
        http_status_code::OK;
  } else {
    response_data[oai::http::kSbiResponseHttpResponseCode] =
        http_status_code::BAD_REQUEST;
    oai::_3gpp::model::ProblemDetails problem_details = {};
    // TODO set problem_details
    to_json(response_data["ProblemDetails"], problem_details);
  }

  // Notify to the result
  if (itti_msg->promise_id > 0) {
    make_future_ready(response_data, itti_msg->promise_id);
    return;
  }
}

//------------------------------------------------------------------------------
void smf_app::handle_sbi_update_configuration(
    std::shared_ptr<itti_sbi_update_smf_configuration>& itti_msg) {
  Logger::smf_app().info(
      "Handle a SMF Configuration Update request from a NF (HTTP version "
      "%d)",
      itti_msg->http_version);

  // Process the request and trigger the response from SMF API Server
  nlohmann::json response_data = {};
  response_data["content"]     = itti_msg->configuration;

  if (update_smf_configuration(response_data["content"])) {
    Logger::smf_app().debug(
        "SMF configuration:\n %s", response_data["content"].dump().c_str());
    response_data[oai::http::kSbiResponseHttpResponseCode] =
        http_status_code::OK;

    // Update SMF profile
    generate_smf_profile();

    // Update SMF profile (complete replacement of the existing profile by a new
    // one)
    if (smf_cfg->register_nrf()) register_to_nrf();

  } else {
    response_data[oai::http::kSbiResponseHttpResponseCode] =
        http_status_code::NOT_ACCEPTABLE;
    oai::_3gpp::model::ProblemDetails problem_details = {};
    // TODO set problem_details
    to_json(response_data["ProblemDetails"], problem_details);
  }

  // Notify to the result
  if (itti_msg->promise_id > 0) {
    make_future_ready(response_data, itti_msg->promise_id);
    return;
  }
}

//---------------------------------------------------------------------------------------------
bool smf_app::read_smf_configuration(nlohmann::json& json_data) {
  smf_cfg->to_json(json_data);
  return true;
}

//---------------------------------------------------------------------------------------------
bool smf_app::update_smf_configuration(nlohmann::json& json_data) {
  // For the moment, we can only update SMF configuration when there's no
  // connected UE
  if (get_number_contexts() == 0) {
    return smf_cfg->from_json(json_data);
  }
  Logger::smf_app().warn(
      "Could not update SMF configuration when there's connected UE!");
  return false;
}

//------------------------------------------------------------------------------
bool smf_app::is_supi_2_smf_context(const std::string& supi) const {
  std::shared_lock lock(m_supi2smf_context);
  if (supi2smf_context.count(supi) > 0) {
    if (supi2smf_context.at(supi) != nullptr) return true;
  }
  return false;
}

//------------------------------------------------------------------------------
std::shared_ptr<smf_context> smf_app::supi_2_smf_context(
    const std::string& supi) const {
  std::shared_lock lock(m_supi2smf_context);
  return supi2smf_context.at(supi);
}

//------------------------------------------------------------------------------
void smf_app::set_supi_2_smf_context(
    const std::string& supi, std::shared_ptr<smf_context> sc) {
  std::unique_lock lock(m_supi2smf_context);
  supi2smf_context[supi] = sc;
}

//------------------------------------------------------------------------------
void smf_app::set_scid_2_smf_context(
    const scid_t& id, std::shared_ptr<smf_context_ref> scf) {
  std::unique_lock lock(m_scid2smf_context);
  scid2smf_context[id] = scf;
}

//------------------------------------------------------------------------------
std::shared_ptr<smf_context_ref> smf_app::scid_2_smf_context(
    const scid_t& scid) const {
  std::shared_lock lock(m_scid2smf_context);
  return scid2smf_context.at(scid);
}

//------------------------------------------------------------------------------
bool smf_app::is_scid_2_smf_context(const scid_t& scid) const {
  std::shared_lock lock(m_scid2smf_context);
  return bool{scid2smf_context.count(scid) > 0};
}

//------------------------------------------------------------------------------
std::vector<scid_t> smf_app::scids_2_smf_context(
    const std::string& supi, const pdu_session_id_t& pid) const {
  std::shared_lock lock(m_scid2smf_context);
  std::vector<scid_t> scids;
  for (const auto& it : scid2smf_context) {
    if ((it.second->supi == supi) and (it.second->pdu_session_id == pid))
      scids.push_back(it.first);
  }
  return scids;
}

//------------------------------------------------------------------------------
void smf_app::remove_scid_2_smf_context(const scid_t& scid) {
  std::unique_lock lock(m_scid2smf_context);
  scid2smf_context.erase(scid);
}

//------------------------------------------------------------------------------
bool smf_app::scid_2_smf_context(
    const scid_t& scid, std::shared_ptr<smf_context_ref>& scf) const {
  std::shared_lock lock(m_scid2smf_context);
  if (scid2smf_context.count(scid) > 0) {
    scf = scid2smf_context.at(scid);
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
uint32_t smf_app::get_number_contexts() const {
  std::shared_lock lock(m_scid2smf_context);
  return scid2smf_context.size();
}

//------------------------------------------------------------------------------
bool smf_app::find_pdu_session(
    const scid_t& scid, std::shared_ptr<smf_pdu_session>& sp) const {
  // get the SMF Context
  std::shared_ptr<smf_context_ref> scf = {};

  if (is_scid_2_smf_context(scid)) {
    scf = scid_2_smf_context(scid);
  } else {
    Logger::smf_app().warn(
        "Context associated with this id " SCID_FMT " does not exit!", scid);
    return false;
  }

  std::string supi                = scf.get()->supi;
  pdu_session_id_t pdu_session_id = scf.get()->pdu_session_id;

  std::shared_ptr<smf_context> sc = {};

  if (is_supi_2_smf_context(supi)) {
    sc = supi_2_smf_context(supi);
    Logger::smf_app().debug("Retrieve SMF context with SUPI %s", supi);
  } else {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF context with SUPI %s!", supi);
    return false;
  }

  // Get PDU Session
  if (!sc.get()->find_pdu_session(pdu_session_id, sp)) {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF PDU Session context!");
    return false;
  }
  if (!sp) return false;
  return true;
}

//------------------------------------------------------------------------------
bool smf_app::use_local_configuration_subscription_data(
    const std::string& dnn_selection_mode) {
  // TODO: should be implemented
  return smf_cfg->use_local_subscription_info;
}

//------------------------------------------------------------------------------
bool smf_app::is_supi_dnn_snssai_subscription_data(
    const std::string& supi, const std::string& dnn,
    const snssai_t& snssai) const {
  // TODO: should be implemented
  return false;  // Session Management Subscription from UDM isn't available
}

//------------------------------------------------------------------------------
bool smf_app::is_create_sm_context_request_valid() const {
  // TODO: should be implemented
  return true;
}

//---------------------------------------------------------------------------------------------
void smf_app::update_pdu_session_status(
    const scid_t& scid, const uint8_t& status) {
  Logger::smf_app().info("Update PDU Session Status");

  // get the SMF Context
  std::shared_ptr<smf_context_ref> scf = {};

  if (is_scid_2_smf_context(scid)) {
    scf = scid_2_smf_context(scid);
  } else {
    Logger::smf_app().warn(
        "Context associated with this id " SCID_FMT " does not exit!", scid);
  }

  std::string supi                = scf.get()->supi;
  pdu_session_id_t pdu_session_id = scf.get()->pdu_session_id;

  std::shared_ptr<smf_context> sc = {};

  if (is_supi_2_smf_context(supi)) {
    sc = supi_2_smf_context(supi);
    Logger::smf_app().debug("Retrieve SMF context with SUPI %s", supi);
  } else {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF context with SUPI %s!", supi);
  }

  // Get PDU Session
  std::shared_ptr<smf_pdu_session> sp = {};

  if (!sc.get()->find_pdu_session(pdu_session_id, sp)) {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF PDU Session context!");
    return;
  }

  sp.get()->set_pdu_session_status(status);
  Logger::smf_app().info(
      "Set PDU Session Status to %s", get_pdu_session_status_str(status));
}

//---------------------------------------------------------------------------------------------
void smf_app::update_pdu_session_upCnx_state(
    const scid_t& scid, const upCnx_state_e& state) {
  Logger::smf_app().info("Update UpCnx_State");

  // get the smf context
  std::shared_ptr<smf_context_ref> scf = {};

  if (is_scid_2_smf_context(scid)) {
    scf = scid_2_smf_context(scid);
  } else {
    Logger::smf_app().warn(
        "Context associated with this id " SCID_FMT " does not exit!", scid);
  }

  std::string supi                = scf.get()->supi;
  pdu_session_id_t pdu_session_id = scf.get()->pdu_session_id;

  std::shared_ptr<smf_context> sc = {};

  if (is_supi_2_smf_context(supi)) {
    sc = supi_2_smf_context(supi);
    Logger::smf_app().debug("Retrieve SMF context with SUPI %s", supi);
  } else {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF context with SUPI %s!", supi);
  }

  // get PDU Session
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!sc.get()->find_pdu_session(pdu_session_id, sp)) {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF PDU Session context!");
    return;
  }

  sp.get()->set_upCnx_state(state);
  Logger::smf_app().info(
      "Set PDU Session UpCnxState to %s",
      upCnx_state_e2str.at(static_cast<int>(state)).c_str());
}

//---------------------------------------------------------------------------------------------
void smf_app::timer_t3591_timeout(timer_id_t timer_id, scid_t scid) {
  // Re-send Session Modification Command ...

  // Get PDU Session
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!find_pdu_session(scid, sp)) {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF PDU Session context!");
    return;
  }

  std::shared_ptr<itti_sbi_msg> pending_n11_msg = {};
  sp.get()->get_pending_n11_msg(pending_n11_msg);

  if (!pending_n11_msg) {
    Logger::smf_app().warn("Could not retrieve the pending message!");
    return;
  }
  std::shared_ptr<itti_sbi_update_sm_context_response> n11_msg =
      std::static_pointer_cast<itti_sbi_update_sm_context_response>(
          pending_n11_msg);

  if (n11_msg) {
    uint8_t number_retransmission = sp.get()->get_number_retransmission_T3591();
    if (number_retransmission <= kNumberRetransmissionTimesT3591) {
      sp.get()->set_number_retransmission_T3591(number_retransmission + 1);
    } else {
      // Update PDU Session status -> ACTIVE
      sp.get()->set_pdu_session_status(pdu_session_status_t::Active);
      // TODO: check 6.3.2.5 a,@3GPP TS 24.501 V16.1.0 (2019-06)
      return;
    }
    Logger::smf_app().info(
        "Sending ITTI message %s to task TASK_SMF_APP to trigger response",
        n11_msg->get_msg_name());
    int ret = itti_inst->send_msg(n11_msg);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_APP",
          n11_msg->get_msg_name());
    } else {
      // Start timer T3591
      sp.get()->timer_T3591 = itti_inst->timer_setup(
          T3591_TIMER_VALUE_SEC, 0, TASK_SMF_APP, TASK_SMF_APP_TRIGGER_T3591,
          scid);
    }
    return;
  }
  return;
}

//---------------------------------------------------------------------------------------------
void smf_app::timer_t3592_timeout(timer_id_t timer_id, scid_t scid) {
  // Re-send Session Release Command ...

  // Get PDU Session
  std::shared_ptr<smf_pdu_session> sp = {};
  if (!find_pdu_session(scid, sp)) {
    Logger::smf_app().warn(
        "Could not retrieve the corresponding SMF PDU Session context!");
    return;
  }

  std::shared_ptr<itti_sbi_msg> pending_n11_msg = {};
  sp.get()->get_pending_n11_msg(pending_n11_msg);

  if (!pending_n11_msg) {
    Logger::smf_app().warn("Could not retrieve the pending message!");
    return;
  }

  std::shared_ptr<itti_sbi_update_sm_context_response> n11_msg =
      std::static_pointer_cast<itti_sbi_update_sm_context_response>(
          pending_n11_msg);

  if (n11_msg) {
    uint8_t number_retransmission = sp.get()->get_number_retransmission_T3592();
    if (number_retransmission <= kNumberRetransmissionTimesT3592) {
      sp.get()->set_number_retransmission_T3592(number_retransmission + 1);
    } else {
      // Update PDU Session status -> INACTIVE -  to be verified
      sp.get()->set_pdu_session_status(pdu_session_status_t::Inactive);
      // The UE never answered the Release Command, so no PDU Session Release
      // Complete will ever arrive and nothing else would free this session.
      // Release it locally, as required by section 6.3.3.5@3GPP TS 24.501
      // after the last expiry of T3592. deallocate_ressources() is guarded, so
      // this is a no-op if the session was already released.
      Logger::smf_app().info(
          "T3592 expired %d times without a PDU Session Release Complete, "
          "releasing the resources locally",
          (int) number_retransmission);
      sp.get()->deallocate_ressources(sp.get()->dnn);
      return;
    }
    Logger::smf_app().info(
        "Sending ITTI message %s to task TASK_SMF_APP to trigger response",
        n11_msg->get_msg_name());
    int ret = itti_inst->send_msg(n11_msg);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_APP",
          n11_msg->get_msg_name());
    } else {
      // Start timer T3591
      sp.get()->timer_T3592 = itti_inst->timer_setup(
          T3592_TIMER_VALUE_SEC, 0, TASK_SMF_APP, TASK_SMF_APP_TRIGGER_T3592,
          scid);
    }
    return;
  }
  return;
}

//---------------------------------------------------------------------------------------------
void smf_app::timer_nrf_heartbeat_timeout(
    timer_id_t timer_id, uint64_t arg2_user) {
  Logger::smf_app().debug("Send ITTI msg to N11 task to trigger NRF Heartbeat");

  std::shared_ptr<itti_sbi_update_nf_instance_request> itti_msg =
      std::make_shared<itti_sbi_update_nf_instance_request>(
          TASK_SMF_APP, TASK_SMF_SBI);

  oai::_3gpp::model::PatchItem patch_item = {};
  oai::_3gpp::model::PatchOperation op;
  op.setEnumValue(
      oai::_3gpp::model::PatchOperation_anyOf::ePatchOperation_anyOf::REPLACE);
  patch_item.setOp(op);
  patch_item.setPath("/nfStatus");
  patch_item.setValue("REGISTERED");
  itti_msg->patch_items.push_back(patch_item);
  itti_msg->smf_instance_id = smf_instance_id;
  itti_msg->http_version    = smf_cfg->http_version;

  int ret = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//---------------------------------------------------------------------------------------------
void smf_app::timer_nrf_registration(timer_id_t timer_id, uint64_t arg2_user) {
  Logger::smf_app().debug(
      "Send ITTI msg to N11 task to trigger NRF Registration");
  register_to_nrf();
}

//---------------------------------------------------------------------------------------------
void smf_app::timer_nrf_deregistration(
    timer_id_t timer_id, uint64_t arg2_user) {
  Logger::smf_app().debug(
      "Send ITTI msg to N11 task to trigger NRF Deregistration");
  deregister_to_nrf();
}

//---------------------------------------------------------------------------------------------
void smf_app::timer_nrf_subscribe_notify(
    timer_id_t timer_id, uint64_t arg2_user) {
  trigger_upf_status_notification_subscribe();
}

//---------------------------------------------------------------------------------------------
n2_sm_info_type_e smf_app::n2_sm_info_type_str2e(
    const std::string& n2_info_type) const {
  std::size_t number_of_types = n2_sm_info_type_e2str.size();
  for (auto i = 0; i < number_of_types; ++i) {
    if (n2_info_type.compare(n2_sm_info_type_e2str.at(i)) == 0) {
      return static_cast<n2_sm_info_type_e>(i);
    }
  }
  return n2_sm_info_type_e::UNKNOWN_TYPE;
}

//---------------------------------------------------------------------------------------------
bool smf_app::get_session_management_subscription_data(
    const std::string& supi, const std::string& dnn, const snssai_t& snssai,
    std::shared_ptr<session_management_subscription> subscription) {
  Logger::smf_app().debug(
      "Get Session Management Subscription from the configuration file");

  std::shared_ptr<dnn_configuration_t> dnn_configuration =
      std::make_shared<dnn_configuration_t>();

  for (const auto& sub : smf_cfg->smf()->get_subscription_info()) {
    oai::_3gpp::model::Snssai snnsai_common_model = sub.get_single_nssai();
    snssai_t sub_snssai(
        snnsai_common_model.getSst(), snnsai_common_model.getSd());

    if (dnn == sub.get_dnn() && snssai == sub_snssai) {
      // PDU Session Type
      pdu_session_type_t pdu_session_type(
          pdu_session_type_e::PDU_SESSION_TYPE_E_IPV4);
      for (const auto& cfg_dnn : smf_cfg->get_dnns()) {
        if (cfg_dnn.get_dnn() == sub.get_dnn()) {
          pdu_session_type = cfg_dnn.get_pdu_session_type();
        }
      }
      Logger::smf_app().debug(
          "Default session type %s", pdu_session_type.to_string());

      dnn_configuration->pdu_session_types.default_session_type =
          pdu_session_type;

      // SSC_Mode
      dnn_configuration->ssc_modes.default_ssc_mode.ssc_mode =
          sub.get_ssc_mode();

      // 5gQosProfile
      dnn_configuration->_5g_qos_profile._5qi = sub.get_default_qos()._5qi;
      dnn_configuration->_5g_qos_profile.arp.priority_level =
          sub.get_default_qos().arp.priority_level;
      dnn_configuration->_5g_qos_profile.arp.preempt_cap =
          sub.get_default_qos().arp.preempt_cap;
      dnn_configuration->_5g_qos_profile.arp.preempt_vuln =
          sub.get_default_qos().arp.preempt_vuln;
      dnn_configuration->_5g_qos_profile.priority_level =
          sub.get_default_qos().priority_level;

      // Session_ambr
      dnn_configuration->session_ambr.uplink = sub.get_session_ambr().uplink;
      dnn_configuration->session_ambr.downlink =
          sub.get_session_ambr().downlink;
      Logger::smf_app().debug(
          "Session AMBR Uplink %s, Downlink %s",
          dnn_configuration->session_ambr.uplink.c_str(),
          dnn_configuration->session_ambr.downlink.c_str());

      subscription->insert_dnn_configuration(dnn, dnn_configuration);
      return true;
    }
  }

  // If there's no corresponding info from the conf file, use the (hardcoded)
  // default QoS parameters
  set_default_qos_parameters(dnn_configuration);
  subscription->insert_dnn_configuration(dnn, dnn_configuration);
  return true;
}

//---------------------------------------------------------------------------------------------
void smf_app::set_default_qos_parameters(
    std::shared_ptr<dnn_configuration_t>& dnn_configuration) {
  dnn_configuration->pdu_session_types.default_session_type.pdu_session_type =
      pdu_session_type_e::PDU_SESSION_TYPE_E_IPV4;
  // SSC_Mode
  dnn_configuration->ssc_modes.default_ssc_mode.ssc_mode = 1;
  // 5gQosProfile
  dnn_configuration->_5g_qos_profile._5qi               = DEFAULT_5QI;
  dnn_configuration->_5g_qos_profile.arp.priority_level = 1;
  dnn_configuration->_5g_qos_profile.arp.preempt_cap    = "NOT_PREEMPT";
  dnn_configuration->_5g_qos_profile.arp.preempt_vuln   = "NOT_PREEMPTABLE";
  dnn_configuration->_5g_qos_profile.priority_level =
      0;  // is set automatically based on 5QI
  // Session_ambr
  dnn_configuration->session_ambr.uplink   = "1000Mbps";
  dnn_configuration->session_ambr.downlink = "1000Mbps";
}

//---------------------------------------------------------------------------------------------
void smf_app::add_promise(
    uint32_t id, boost::shared_ptr<boost::promise<nlohmann::json>>& p) {
  std::unique_lock lock(m_promises);
  promises.emplace(id, p);
}

//---------------------------------------------------------------------------------------------
void smf_app::trigger_create_context_error_response(
    const uint32_t& http_code, const uint8_t& cause,
    const std::string& n1_sm_msg, uint32_t& promise_id) {
  Logger::smf_app().debug(
      "Send ITTI msg to SMF APP to trigger the response of Server");

  oai::_3gpp::model::SmContextCreateError sm_context   = {};
  oai::_3gpp::model::ExtProblemDetails problem_details = {};
  oai::_3gpp::model::RefToBinaryData refToBinaryData   = {};
  Logger::smf_app().warn("Create SmContextCreateError");
  problem_details.setCause(pdu_session_application_error_e2str.at(cause));
  sm_context.setError(problem_details);
  refToBinaryData.setContentId(oai::utils::N1_SM_CONTENT_ID);
  sm_context.setN1SmMsg(refToBinaryData);

  pdu_session_create_sm_context_response sm_context_response = {};
  nlohmann::json json_data                                   = {};
  to_json(json_data, sm_context);
  sm_context_response.set_json_data(json_data);
  sm_context_response.set_json_format("application/problem+json");
  sm_context_response.set_n1_sm_message(n1_sm_msg);
  sm_context_response.set_http_code(http_code);
  trigger_session_create_sm_context_response(sm_context_response, promise_id);
}

//---------------------------------------------------------------------------------------------
void smf_app::trigger_update_context_error_response(
    const uint32_t& http_code, const uint8_t& cause, uint32_t& promise_id) {
  Logger::smf_app().debug(
      "Send ITTI msg to SMF APP to trigger the response of API Server");

  oai::_3gpp::model::SmContextUpdateError smContextUpdateError = {};
  oai::_3gpp::model::ExtProblemDetails problem_details         = {};
  problem_details.setCause(pdu_session_application_error_e2str.at(cause));
  smContextUpdateError.setError(problem_details);

  pdu_session_update_sm_context_response sm_context_response = {};
  nlohmann::json json_data                                   = {};
  to_json(json_data, smContextUpdateError);
  sm_context_response.set_json_data(json_data);
  sm_context_response.set_json_format("application/problem+json");
  sm_context_response.set_http_code(http_code);
  trigger_session_update_sm_context_response(sm_context_response, promise_id);
}

//---------------------------------------------------------------------------------------------
void smf_app::trigger_update_context_error_response(
    const uint32_t& http_code, const uint8_t& cause,
    const std::string& n1_sm_msg, uint32_t& promise_id) {
  Logger::smf_app().debug(
      "Send ITTI msg to SMF APP to trigger the response of HTTP Server");

  oai::_3gpp::model::SmContextUpdateError smContextUpdateError = {};
  oai::_3gpp::model::ExtProblemDetails problem_details         = {};
  problem_details.setCause(pdu_session_application_error_e2str.at(cause));
  smContextUpdateError.setError(problem_details);

  pdu_session_update_sm_context_response sm_context_response = {};
  nlohmann::json json_data                                   = {};
  to_json(json_data, smContextUpdateError);
  sm_context_response.set_json_data(json_data);
  sm_context_response.set_json_format("application/problem+json");
  sm_context_response.set_n1_sm_message(n1_sm_msg);
  sm_context_response.set_http_code(http_code);
  trigger_session_update_sm_context_response(sm_context_response, promise_id);
}

//------------------------------------------------------------------------------
void smf_app::trigger_sm_policy_update_notify_error_response(
    const uint32_t& http_code, const uint8_t& cause,
    const std::vector<RuleReport>& rule_reports,
    const std::vector<SessionRuleReport>& sess_rule_reports,
    uint32_t& promise_id) {
  Logger::smf_app().debug(
      "Send ITTI msg to SMF APP to trigger the policy notify error response of "
      "HTTP Server");

  ErrorReport error_report       = {};
  ProblemDetails problem_details = {};
  problem_details.setStatus(static_cast<int>(http_code));

  if (static_cast<size_t>(cause) < smf_server_application_error_e2str.size()) {
    problem_details.setCause(smf_server_application_error_e2str.at(cause));
  } else {
    problem_details.setCause("UNKNOWN_ERROR");
  }
  error_report.setError(problem_details);

  if (!rule_reports.empty()) {
    error_report.setRuleReports(rule_reports);
    Logger::smf_app().warn(
        "Appending %zu PCC rule report(s) to the PCF error report.",
        rule_reports.size());
  }
  if (!sess_rule_reports.empty()) {
    error_report.setSessRuleReports(sess_rule_reports);
    Logger::smf_app().warn(
        "Appending %zu Session rule report(s) to the PCF error report.",
        sess_rule_reports.size());
  }

  nlohmann::json json_data = {};
  to_json(json_data, error_report);
  pdu_session_sm_policy_update_notify_response policy_response = {};
  policy_response.set_json_data(json_data);
  policy_response.set_json_format("application/problem+json");
  policy_response.set_http_code(http_code);
  trigger_session_update_sm_association_response(policy_response, promise_id);
}

//------------------------------------------------------------------------------
void smf_app::make_future_ready(
    const nlohmann::json& response_message_json, uint32_t& pid) {
  Logger::smf_app().debug(
      "Trigger the response from SMF: Set promise with ID %ld to ready", pid);
  std::unique_lock lock(m_promises);
  if (promises.count(pid) > 0) {
    promises[pid]->set_value(response_message_json);
    // Remove this promise from list
    promises.erase(pid);
  }
}

//---------------------------------------------------------------------------------------------
void smf_app::trigger_http_response(
    const uint32_t& http_code, uint32_t& promise_id, uint8_t msg_type) {
  Logger::smf_app().debug(
      "Send ITTI msg to SMF APP to trigger the response of HTTP Server");

  nlohmann::json response_message_json = {};
  response_message_json["http_code"]   = http_code;

  make_future_ready(response_message_json, promise_id);
  return;
}

//------------------------------------------------------------------------------
void smf_app::trigger_session_create_sm_context_response(
    pdu_session_create_sm_context_response& sm_context_response,
    uint32_t& pid) {
  Logger::smf_app().debug(
      "Trigger PDU Session Create SM Context Response: Set promise with ID "
      "%d "
      "to ready",
      pid);

  nlohmann::json response_message_json = {};
  sm_context_response.to_json(response_message_json);
  make_future_ready(response_message_json, pid);
  return;
}

//------------------------------------------------------------------------------
void smf_app::trigger_session_update_sm_context_response(
    pdu_session_update_sm_context_response& sm_context_response,
    uint32_t& pid) {
  Logger::smf_app().debug(
      "Trigger PDU Session Update SM Context Response: Set promise with ID "
      "%d "
      "to ready",
      pid);
  nlohmann::json response_message_json = {};
  sm_context_response.to_json(response_message_json);
  make_future_ready(response_message_json, pid);
  return;
}

//------------------------------------------------------------------------------
void smf_app::trigger_session_update_sm_association_response(
    pdu_session_sm_policy_update_notify_response& sm_context_response,
    uint32_t& pid) {
  Logger::smf_app().debug(
      "Trigger PDU Session Update SM Association Response: Set promise with ID "
      "%d "
      "to ready",
      pid);
  nlohmann::json response_message_json = {};
  sm_context_response.to_json(response_message_json);
  make_future_ready(response_message_json, pid);
  return;
}

//---------------------------------------------------------------------------------------------
void smf_app::add_event_subscription(
    evsub_id_t sub_id, smf_event_t ev, std::shared_ptr<smf_subscription> ss) {
  Logger::smf_app().debug(
      "Add an Event subscription (Sub ID %d, Event %d)", sub_id, (uint8_t) ev);
  std::unique_lock lock(m_smf_event_subscriptions);
  smf_event_subscriptions.emplace(std::make_pair(sub_id, ev), ss);
}

//---------------------------------------------------------------------------------------------
void smf_app::get_ee_subscriptions(
    smf_event_t ev,
    std::vector<std::shared_ptr<smf_subscription>>& subscriptions) {
  for (auto const& i : smf_event_subscriptions) {
    if ((uint8_t) std::get<1>(i.first) == (uint8_t) ev) {
      Logger::smf_app().debug(
          "Found an event subscription (Event ID %d, Event %d)",
          (uint8_t) std::get<0>(i.first), (uint8_t) ev);
      subscriptions.push_back(i.second);
    }
  }
}

//---------------------------------------------------------------------------------------------
void smf_app::get_ee_subscriptions(
    evsub_id_t sub_id,
    std::vector<std::shared_ptr<smf_subscription>>& subscriptions) {
  for (auto const& i : smf_event_subscriptions) {
    if (i.first.first == sub_id) {
      subscriptions.push_back(i.second);
    }
  }
}

//---------------------------------------------------------------------------------------------
void smf_app::get_ee_subscriptions(
    smf_event_t ev, std::string supi, pdu_session_id_t pdu_session_id,
    std::vector<std::shared_ptr<smf_subscription>>& subscriptions) {
  for (auto const& i : smf_event_subscriptions) {
    if ((i.first.second == ev) && (i.second->supi == supi) &&
        (i.second->pdu_session_id == pdu_session_id)) {
      subscriptions.push_back(i.second);
    }
  }
}

//------------------------------------------------------------------------------
void smf_app::generate_uuid() {
  smf_instance_id = to_string(boost::uuids::random_generator()());
}

//---------------------------------------------------------------------------------------------
void smf_app::generate_smf_profile() {
  // TODO: remove hardcoded values

  nf_instance_profile = smf_profile();

  nf_instance_profile.set_nf_instance_id(smf_instance_id);
  nf_instance_profile.set_nf_instance_name("OAI-SMF");
  nf_instance_profile.set_nf_type("SMF");
  nf_instance_profile.set_nf_status("REGISTERED");
  nf_instance_profile.set_nf_heartBeat_timer(50);
  nf_instance_profile.set_nf_priority(1);
  nf_instance_profile.set_nf_capacity(100);
  nf_instance_profile.add_nf_ipv4_addresses(smf_cfg->sbi.addr4);
  nf_instance_profile.set_fqdn(smf_cfg->get_local()->get_host());

  // NF services
  // IP Endpoint (common for each service)
  ip_endpoint_t endpoint = {};
  std::vector<struct in_addr> addrs;
  nf_instance_profile.get_nf_ipv4_addresses(addrs);
  endpoint.ipv4_address = addrs[0];  // TODO: use first IP ADDR for now
  endpoint.transport    = "TCP";
  endpoint.port         = smf_cfg->sbi.port;
  if (smf_cfg->http_version == 2) endpoint.port = smf_cfg->sbi_http2_port;

  // nsmf-pdusession
  nf_service_t nf_service = {};
  nf_service.service_name = "nsmf-pdusession";
  nf_service.service_instance_id =
      smf_instance_id + "-" + nf_service.service_name;
  nf_service_version_t version = {};
  version.api_version_in_uri   = "v1";
  version.api_full_version     = "1.0.0";  // TODO: to be updated
  nf_service.versions.push_back(version);
  nf_service.scheme            = "http";
  nf_service.nf_service_status = "REGISTERED";
  nf_service.ip_endpoints.push_back(endpoint);

  nf_instance_profile.add_nf_service_list(nf_service);

  // nsmf-event-exposure
  nf_service_t nf_service_evts = {};
  nf_service_evts.service_name = "nsmf-event-exposure";
  nf_service_evts.service_instance_id =
      smf_instance_id + "-" + nf_service_evts.service_name;
  nf_service_version_t version_evts = {};
  version_evts.api_version_in_uri   = "v1";
  version_evts.api_full_version     = "1.0.0";  // TODO: to be updated
  nf_service_evts.versions.push_back(version_evts);
  nf_service_evts.scheme            = "http";
  nf_service_evts.nf_service_status = "REGISTERED";
  nf_service_evts.ip_endpoints.push_back(endpoint);

  nf_instance_profile.add_nf_service(nf_service);
  nf_instance_profile.add_nf_service(nf_service_evts);

  // TODO: custom info

  int i = 0;

  auto smf_info = smf_cfg->smf()->get_smf_info();

  // TODO we should just use the auto-generated NF profile, then we do not need
  // this conversion here
  for (const auto& snssai_item : smf_info.getSNssaiSmfInfoList()) {
    snssai_t snssai = snssai_t(
        snssai_item.getSNssai().getSst(), snssai_item.getSNssai().getSd());
    std::vector<snssai_t> ss = {};
    nf_instance_profile.get_nf_snssais(ss);
    auto found = std::find(ss.begin(), ss.end(), snssai);
    if (found == ss.end()) {
      nf_instance_profile.add_snssai(snssai);
    }

    // SMF info
    snssai_smf_info_item_t smf_info_item = {};
    for (const auto& dnn : snssai_item.getDnnSmfInfoList()) {
      dnn_smf_info_item_t dnn_item = {.dnn = dnn.getDnn()};
      smf_info_item.dnn_smf_info_list.push_back(dnn_item);
    }
    smf_info_item.snssai = snssai;
    nf_instance_profile.add_smf_info_item(smf_info_item);
  }

  // Display the profile
  nf_instance_profile.display();
}

//---------------------------------------------------------------------------------------------
void smf_app::register_to_nrf() {
  Logger::smf_app().debug("Register SMF with NRF");
  // Send request to N11 to send NF registration to NRF

  Logger::smf_app().debug(
      "Send ITTI msg to N11 task to trigger the registration request to NRF");

  std::shared_ptr<itti_sbi_register_nf_instance_request> itti_msg =
      std::make_shared<itti_sbi_register_nf_instance_request>(
          TASK_SMF_APP, TASK_SMF_SBI);
  itti_msg->profile      = nf_instance_profile;
  itti_msg->http_version = smf_cfg->http_version;
  int ret                = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//------------------------------------------------------------------------------
void smf_app::deregister_to_nrf() {
  if (!smf_cfg->register_nrf()) return;

  Logger::smf_app().debug(
      "Send ITTI msg to SBI task to trigger the deregistration request to "
      "NRF");

  std::shared_ptr<itti_sbi_deregister_nf_instance> itti_msg =
      std::make_shared<itti_sbi_deregister_nf_instance>(
          TASK_SMF_APP, TASK_SMF_SBI);
  itti_msg->smf_instance_id = smf_instance_id;
  itti_msg->http_version    = smf_cfg->http_version;
  int ret                   = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//------------------------------------------------------------------------------
void smf_app::trigger_upf_discovery() {
  Logger::smf_app().debug(
      "Send ITTI msg to N11 task to trigger UPF discovery from NRF");

  std::shared_ptr<itti_sbi_discover_upf> itti_msg =
      std::make_shared<itti_sbi_discover_upf>(TASK_SMF_APP, TASK_SMF_SBI);

  itti_msg->dnn = std::make_optional<std::string>(smf_cfg->get_default_dnn());
  // TODO: NSSAI
  // itti_msg->snssai       = smf_cfg->default_snssai;

  int ret = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//------------------------------------------------------------------------------
void smf_app::trigger_upf_status_notification_subscribe() {
  Logger::smf_app().debug(
      "Send ITTI msg to N11 task to subscribe to UPF status notification "
      "from NRF");

  std::shared_ptr<itti_sbi_subscribe_upf_status_notify> itti_msg =
      std::make_shared<itti_sbi_subscribe_upf_status_notify>(
          TASK_SMF_APP, TASK_SMF_SBI);

  nlohmann::json json_data = {};
  unsigned int port        = smf_cfg->sbi.port;
  if (smf_cfg->http_version == 2) port = smf_cfg->sbi_http2_port;
  // TODO: remove hardcoded values by using model SubscriptionData
  json_data["nfStatusNotificationUri"] =
      "http://" +
      std::string(inet_ntoa(*((struct in_addr*) &smf_cfg->sbi.addr4))) + ":" +
      std::to_string(port) +
      oai::smf::api::smf_sbi_helper::SmfStatusNotifyBase() +
      oai::smf::api::smf_sbi_helper::SmfStatusNotifyPathSubscriptions;

  json_data["subscrCond"]["nfType"] = "UPF";
  // json_data["subscriptionId"]       =
  // "12345-x3Lf57A:nid=abc123def45:oai-smf";
  json_data["reqNotifEvents"] = nlohmann::json::array();
  json_data["reqNotifEvents"].push_back("NF_REGISTERED");
  json_data["reqNotifEvents"].push_back("NF_DEREGISTERED");
  json_data["validityTime"] = "20390531T235959";

  auto nrf_sbi    = smf_cfg->get_nf(oai::config::NRF_CONFIG_NAME)->get_sbi();
  std::string url = oai::smf::api::smf_sbi_helper::get_nrf_nfm_api_root(
                        nrf_sbi, smf_cfg->enable_tls()) +
                    oai::smf::api::smf_sbi_helper::NrfNfmPathSubscriptions;
  itti_msg->url          = url;
  itti_msg->json_data    = json_data;
  itti_msg->http_version = smf_cfg->http_version;
  int ret                = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//------------------------------------------------------------------------------
std::string smf_app::get_smf_instance_id() const {
  return smf_instance_id;
}

//------------------------------------------------------------------------------
void smf_app::reply_with_pdu_session_establishment_reject(
    pdu_session_msg& msg, std::string& n1_sm_message, uint8_t sm_cause,
    const uint32_t& http_code, const uint8_t& cause, uint32_t& promise_id) {
  if (smf_n1::get_instance().create_n1_pdu_session_establishment_reject(
          msg, n1_sm_message, sm_cause)) {
    std::string n1_sm_message_hex = {};
    conv::convert_string_2_hex(n1_sm_message, n1_sm_message_hex);
    // Trigger the reply to AMF
    trigger_create_context_error_response(
        http_status_code::FORBIDDEN, PDU_SESSION_APPLICATION_ERROR_N1_SM_ERROR,
        n1_sm_message_hex, promise_id);
  } else {
    // Trigger the reply to AMF
    trigger_http_response(
        http_status_code::INTERNAL_SERVER_ERROR, promise_id,
        N11_SESSION_CREATE_SM_CONTEXT_RESPONSE);
  }
}

//------------------------------------------------------------------------------
bool smf_app::get_sm_data(
    const std::string& supi, const std::string& dnn, const snssai_t& snssai,
    std::shared_ptr<session_management_subscription>& subscription,
    plmn_t plmn) {
  boost::shared_ptr<boost::promise<nlohmann::json>> p =
      boost::make_shared<boost::promise<nlohmann::json>>();
  boost::shared_future<nlohmann::json> f;
  f = p->get_future();

  // Generate ID for this promise (to be used in SMF-APP)
  uint32_t promise_id = generate_promise_id();
  Logger::smf_app().debug("Promise ID generated %d", promise_id);
  add_promise(promise_id, p);

  std::shared_ptr<itti_sbi_retrieve_sm_data> itti_msg =
      std::make_shared<itti_sbi_retrieve_sm_data>(
          TASK_SMF_APP, TASK_SMF_SBI, promise_id);

  itti_msg->supi   = supi;
  itti_msg->dnn    = dnn;
  itti_msg->snssai = snssai;
  itti_msg->plmn   = plmn;

  int ret = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }

  // Wait for the result available and process accordingly
  std::optional<nlohmann::json> result_opt = std::nullopt;
  oai::utils::utils::wait_for_result(f, result_opt);

  // process data
  uint32_t http_response_code = 0;
  nlohmann::json json_data    = {};

  if (result_opt.has_value()) {
    Logger::smf_app().debug("Got result for promise ID %d", promise_id);
    nlohmann::json result = result_opt.value();

    if (result.find(oai::http::kSbiResponseHttpResponseCode) != result.end()) {
      http_response_code =
          result[oai::http::kSbiResponseHttpResponseCode].get<int>();
    }

    if (result.find(oai::http::kSbiResponseJsonData) != result.end()) {
      json_data = result[oai::http::kSbiResponseJsonData];
    }

  } else {
    return false;
  }

  // Process the response
  if (!json_data.empty()) {
    if (json_data.type() == nlohmann::json::value_t::array) {
      if (!json_data[0].empty())
        json_data = json_data[0];  // Array with only 1 member!
    }

    Logger::smf_app().debug("Response from UDM %s", json_data.dump().c_str());

    // Verify SNSSAI
    oai::_3gpp::model::Snssai snssai_model_requested = {};
    xgpp_conv::snssai_to_model(snssai, snssai_model_requested);

    oai::_3gpp::model::Snssai snssai_model_from_udm = {};

    if (json_data.find("singleNssai") == json_data.end()) return false;
    if (json_data["singleNssai"].find("sst") !=
        json_data["singleNssai"].end()) {
      uint8_t sst = json_data["singleNssai"]["sst"].get<uint8_t>();
      snssai_model_from_udm.setSst(sst);
    }
    if (json_data["singleNssai"].find("sd") != json_data["singleNssai"].end()) {
      std::string sd_str = json_data["singleNssai"]["sd"];
      snssai_model_from_udm.setSd(sd_str);
    }

    if (snssai_model_from_udm != snssai_model_requested) return false;

    // Verify DNN configurations
    if (json_data.find("dnnConfigurations") == json_data.end()) return false;
    Logger::smf_app().debug(
        "DNN Configurations %s", json_data["dnnConfigurations"].dump().c_str());

    // Retrieve SessionManagementSubscription and store in the context
    // TODO: use SessionManagementSubscriptionData model
    for (nlohmann::json::iterator it = json_data["dnnConfigurations"].begin();
         it != json_data["dnnConfigurations"].end(); ++it) {
      Logger::smf_app().debug("DNN %s", it.key().c_str());
      if (it.key().compare(dnn) == 0) {
        // Get DNN configuration
        try {
          std::shared_ptr<dnn_configuration_t> dnn_configuration =
              std::make_shared<dnn_configuration_t>();
          // PDU Session Type (Mandatory)
          std::string default_session_type =
              it.value()["pduSessionTypes"]["defaultSessionType"];
          Logger::smf_app().debug(
              "Default session type %s", default_session_type.c_str());
          pdu_session_type_t pdu_session_type(default_session_type);
          dnn_configuration->pdu_session_types.default_session_type =
              pdu_session_type;
          // PDU Session Types: allowed ones (Optional)
          if (it.value()["pduSessionTypes"].contains("allowedSessionTypes")) {
            for (const auto& t :
                 it.value()["pduSessionTypes"]["allowedSessionTypes"]) {
              dnn_configuration->pdu_session_types.allowed_session_types
                  .push_back(pdu_session_type_t(t.get<std::string>()));
            }
          }

          // SSC_Mode (Mandatory)
          std::string default_ssc_mode =
              it.value()["sscModes"]["defaultSscMode"];
          Logger::smf_app().debug(
              "Default SSC Mode %s", default_ssc_mode.c_str());
          ssc_mode_t ssc_mode(default_ssc_mode);
          dnn_configuration->ssc_modes.default_ssc_mode = ssc_mode;

          // 5gQosProfile (Optional)
          if (it.value().find("5gQosProfile") != it.value().end()) {
            dnn_configuration->_5g_qos_profile._5qi =
                it.value()["5gQosProfile"]["5qi"];
            dnn_configuration->_5g_qos_profile.arp.priority_level =
                it.value()["5gQosProfile"]["arp"]["priorityLevel"];
            dnn_configuration->_5g_qos_profile.arp.preempt_cap =
                it.value()["5gQosProfile"]["arp"]["preemptCap"];
            dnn_configuration->_5g_qos_profile.arp.preempt_vuln =
                it.value()["5gQosProfile"]["arp"]["preemptVuln"];
            // Optional
            if (it.value()["5gQosProfile"].find("priorityLevel") !=
                it.value()["5gQosProfile"].end()) {
              dnn_configuration->_5g_qos_profile.priority_level =
                  it.value()["5gQosProfile"]["priorityLevel"];
            }
          }

          // session_ambr (Optional)
          if (it.value().find("sessionAmbr") != it.value().end()) {
            dnn_configuration->session_ambr.uplink =
                it.value()["sessionAmbr"]["uplink"];
            dnn_configuration->session_ambr.downlink =
                it.value()["sessionAmbr"]["downlink"];
            Logger::smf_app().debug(
                "Session AMBR Uplink %s, Downlink %s",
                dnn_configuration->session_ambr.uplink.c_str(),
                dnn_configuration->session_ambr.downlink.c_str());
          }

          // Static IP Addresses (Optional)
          if (it.value().find("staticIpAddress") != it.value().end()) {
            for (const auto& ip_addr : it.value()["staticIpAddress"]) {
              if (ip_addr.find("ipv4Addr") != ip_addr.end()) {
                std::string ue_ip_str = ip_addr["ipv4Addr"].get<std::string>();
                in_addr ue_ipv4_addr =
                    oai::utils::conv::fromString(oai::utils::trim(ue_ip_str));
                ip_address_t ue_ip = {};
                ue_ip              = ue_ipv4_addr;
                dnn_configuration->static_ip_addresses.push_back(ue_ip);
              } else if (ip_addr.find("ipv6Addr") != ip_addr.end()) {
                std::string ue_ip_str = ip_addr["ipv6Addr"].get<std::string>();
                in6_addr ue_ipv6_addr =
                    oai::utils::conv::fromStringV6(oai::utils::trim(ue_ip_str));

                ip_address_t ue_ip = {};
                ue_ip              = ue_ipv6_addr;
                dnn_configuration->static_ip_addresses.push_back(ue_ip);
              } else if (ip_addr.find("ipv6Prefix") != ip_addr.end()) {
                in6_addr ipv6_prefix;
                std::string prefix_str =
                    ip_addr["ipv6Prefix"].get<std::string>();
                std::vector<std::string> words = {};
                boost::split(
                    words, prefix_str, boost::is_any_of("/"),
                    boost::token_compress_on);
                if (words.size() != 2) {
                  Logger::smf_app().error(
                      "Bad value for UE IPv6 Prefix %s", prefix_str.c_str());
                  return RETURNerror;
                }
                ipv6_prefix = oai::utils::conv::fromStringV6(
                    oai::utils::trim(words.at(0)));

                ip_address_t ue_ip           = {};
                ipv6_prefix_t ue_ipv6_prefix = {};
                ue_ipv6_prefix.prefix_len =
                    std::stoi(oai::utils::trim(words.at(1)));
                ue_ipv6_prefix.prefix = ipv6_prefix;
                ue_ip                 = ue_ipv6_prefix;
                dnn_configuration->static_ip_addresses.push_back(ue_ip);
              }
            }
          }

          // Static Framed-Route (Optional)
          if (it.value().find("ipv4FrameRouteList") != it.value().end()) {
            for (const auto& framed_route : it.value()["ipv4FrameRouteList"]) {
              dnn_configuration->ipv4_frame_routes.push_back(
                  framed_route["ipv4Mask"].get<std::string>());
            }
          }

          subscription->insert_dnn_configuration(it.key(), dnn_configuration);
          return true;
        } catch (nlohmann::json::exception& e) {
          Logger::smf_app().warn(
              "Exception message %s, exception id %d ", e.what(), e.id);
          return false;
        } catch (std::exception& e) {
          Logger::smf_app().warn("Exception message %s", e.what());
          return false;
        }
      }
    }
    return true;
  } else {
    return false;
  }
}

//------------------------------------------------------------------------------
void smf_app::subscribe_sdm_subscriptions(
    const std::string& supi, const std::string& dnn, const snssai_t& snssai,
    plmn_t plmn) {
  // Prepare the request to be sent to UDM
  oai::_3gpp::model::SdmSubscription sdm_subscription = {};

  sdm_subscription.setNfInstanceId(
      nf_instance_profile.get_nf_instance_id());  // NF instance id

  // Callback URI
  std::string fmr_format_str = {};
  oai::smf::api::smf_sbi_helper::get_fmt_format_form(
      oai::smf::api::smf_sbi_helper::SmfCallbackPathSdmSubscription,
      fmr_format_str);
  std::string smf_callback_sdm_notification_uri =
      smf_cfg->sbi.get_ipv4_root() +
      oai::smf::api::smf_sbi_helper::SmfCallbackBase() +
      fmt::format(fmr_format_str, supi);
  sdm_subscription.setCallbackReference(smf_callback_sdm_notification_uri);
  // TODO: expires/implicitUnsubscribe
  // PLMN ID
  oai::_3gpp::model::PlmnId plmn_id_requested = {};
  plmn_id_requested.setMcc(plmn.mcc);
  plmn_id_requested.setMnc(plmn.mnc);

  sdm_subscription.setPlmnId(plmn_id_requested);
  sdm_subscription.setMonitoredResourceUris(
      {oai::smf::api::smf_sbi_helper::get_udm_sdm_sm_data_uri(supi)});
  sdm_subscription.setDnn(dnn);  // DNN
  // singleNssai
  oai::_3gpp::model::Snssai snssai_model_requested = {};
  xgpp_conv::snssai_to_model(snssai, snssai_model_requested);
  sdm_subscription.setSingleNssai(snssai_model_requested);
  // TODO: Report/immediateReport

  nlohmann::json sdm_subscription_json = {};
  to_json(sdm_subscription_json, sdm_subscription);

  std::shared_ptr<itti_sbi_subscribe_sdm_subscriptions> itti_msg =
      std::make_shared<itti_sbi_subscribe_sdm_subscriptions>(
          TASK_SMF_APP, TASK_SMF_SBI);

  itti_msg->supi             = supi;
  itti_msg->sdm_subscription = sdm_subscription_json;

  int ret = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_msg->get_msg_name());
  }
}

//------------------------------------------------------------------------------
void smf_app::get_dnn_snssai_key(
    const std::string& dnn, const oai::_3gpp::model::Snssai& snssai,
    std::string& key) {
  oai::_3gpp::model::Snssai snssai_3gpp_model = snssai;
  snssai_3gpp_model.parse_sd_int_with_hex();
  key = dnn + std::to_string(snssai_3gpp_model.getSst()) +
        snssai_3gpp_model.getSd();
  Logger::smf_app().debug("Key for DNN, SNSSAI: %s", key);
}

//------------------------------------------------------------------------------
// Resolve a configured or NRF-discovered UPF host to an IPv4 address, so a name
// and the address it denotes compare equal.
static bool upf_host_to_ipv4(const std::string& host, struct in_addr& addr) {
  static const std::regex ipv4_re(IPV4_ADDRESS_VALIDATOR_REGEX);
  if (std::regex_match(host, ipv4_re)) {
    addr = oai::utils::conv::fromString(host);
    return true;
  }
  std::string resolved = {};
  uint32_t port        = 0;
  uint8_t addr_type    = 0;
  try {
    if (!oai::utils::fqdn::resolve(host, resolved, port, addr_type) ||
        addr_type != 0) {
      return false;
    }
  } catch (const std::runtime_error&) {
    return false;
  }
  addr = oai::utils::conv::fromString(resolved);
  return true;
}

//------------------------------------------------------------------------------
bool smf_app::process_upf_profile(
    const oai::_3gpp::model::NFProfile& upf_profile) {
  Logger::smf_app().debug("Process UPF Profile");

  if (upf_profile.getNfType().getEnumValue() !=
      NFType_anyOf::eNFType_anyOf::UPF) {
    Logger::smf_app().warn("Not a UPF profile, ignored!");
    return false;
  }

  if (!upf_profile.upfInfoIsSet()) {
    Logger::smf_app().error("UPF Profile needs to be set in the NF Profile");
    return false;
  }

  std::string host = {};

  if (upf_profile.fqdnIsSet()) {
    host = upf_profile.getFqdn();
  } else if (upf_profile.ipv4AddressesIsSet()) {
    for (const auto& ipv4 : upf_profile.getIpv4Addresses()) {
      host = ipv4;
    }
  }

  upf local_upf_cfg = DEFAULT_UPF;
  bool found        = false;

  // The NF profile carries an IP address while upfs[].host is usually a name:
  // compare the resolved addresses, or the operator's per-UPF config is lost.
  struct in_addr discovered = {};
  bool discovered_ok        = upf_host_to_ipv4(host, discovered);

  for (const auto& upf_cfg : smf_cfg->smf()->get_upfs()) {
    struct in_addr cfg_addr = {};
    if (upf_cfg.get_host() == host ||
        (discovered_ok && upf_host_to_ipv4(upf_cfg.get_host(), cfg_addr) &&
         cfg_addr.s_addr == discovered.s_addr)) {
      found = true;
      Logger::smf_app().debug(
          "Found UPF %s in configuration (configured as %s), take config "
          "from there",
          host.c_str(), upf_cfg.get_host().c_str());
      local_upf_cfg = upf_cfg;
    }
  }

  if (!found) {
    Logger::smf_app().debug(
        "UPF with host name %s was not found in configuration, take "
        "default configuration",
        host);
    // we use the same default behavior for locally configured and
    // NRF-received UPF
    local_upf_cfg =
        upf(host, local_upf_cfg.get_port(),
            local_upf_cfg.enable_usage_reporting(), local_upf_cfg.enable_qers(),
            local_upf_cfg.enable_dl_pdr_in_session_establishment(),
            local_upf_cfg.get_local_n3_ip());
  }
  local_upf_cfg.set_upf_info(upf_profile.getUpfInfo());

  // Trigger N4 association request with retry if needed
  auto itti_msg =
      std::make_shared<itti_n4_association_retry>(TASK_SMF_APP, TASK_SMF_APP);
  itti_msg->upf_cfg = local_upf_cfg;
  int ret           = itti_inst->send_msg(itti_msg);
  if (RETURNok != ret) {
    Logger::smf_n4().error(
        "Could not send ITTI message %s to task TASK_SMF_N4",
        itti_msg->get_msg_name());
    return false;
  }
  return true;
}
