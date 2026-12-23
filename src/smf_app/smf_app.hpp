/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_SMF_APP_HPP_SEEN
#define FILE_SMF_APP_HPP_SEEN

#include <boost/thread.hpp>
#include <boost/thread/future.hpp>
#include <future>
#include <map>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>

#include "3gpp_29.502.h"
#include "ProblemDetails.h"
#include "UpfInfo.h"
#include "itti_msg_n4.hpp"
#include "itti_msg_sbi.hpp"
#include "smf.h"
#include "smf_context.hpp"
#include "smf_msg.hpp"
#include "smf_pco.hpp"
#include "smf_profile.hpp"
#include "smf_subscription.hpp"

namespace oai::app::smf {

#define TASK_SMF_APP_TRIGGER_T3591 (0)
#define TASK_SMF_APP_TIMEOUT_T3591 (1)
#define TASK_SMF_APP_TRIGGER_T3592 (2)
#define TASK_SMF_APP_TIMEOUT_T3592 (3)
#define TASK_SMF_APP_TIMEOUT_NRF_HEARTBEAT (4)
#define TASK_SMF_APP_TIMEOUT_NRF_DEREGISTRATION (5)
#define TASK_SMF_APP_TIMEOUT_NRF_REGISTRATION (6)
#define TASK_SMF_APP_TIMEOUT_NRF_NF_SUBSCRIBE_NOTIFY (7)
#define TASK_SMF_APP_TIMEOUT_PAGING_N2_WAIT (8)

// Table 10.3.2 @3GPP TS 24.501 V16.1.0 (2019-06)
#define T3591_TIMER_VALUE_SEC 16
#define T3591_TIMER_MAX_RETRIES 4
#define T3592_TIMER_VALUE_SEC 16
#define T3592_TIMER_MAX_RETRIES 4

class smf_context_ref {
 public:
  smf_context_ref() { clear(); }

  void clear() {
    supi           = {};
    pdu_session_id = 0;
  }

  std::string supi;
  pdu_session_id_t pdu_session_id;
};

class smf_app {
 private:
  std::thread::id thread_id;
  std::thread thread;

  std::map<seid_t, std::shared_ptr<smf_context>> seid2smf_context;
  mutable std::shared_mutex m_seid2smf_context;

  std::map<std::string, std::shared_ptr<smf_context>> supi2smf_context;
  mutable std::shared_mutex m_supi2smf_context;

  oai::utils::uint_generator<uint32_t> sm_context_ref_generator;
  // Added to every SM context reference. A restarted SMF starts the generator
  // from 0 again; with a new offset it does not hand out the references of
  // its previous run, which an AMF may still hold.
  scid_t sm_context_ref_offset = 0;
  std::map<scid_t, std::shared_ptr<smf_context_ref>> scid2smf_context;

  oai::utils::uint_generator<uint64_t> seid_generator;

  oai::utils::uint_generator<uint32_t> teid_generator;

  oai::utils::uint_generator<uint32_t> evsub_id_generator;
  std::map<
      std::pair<evsub_id_t, smf_event_t>, std::shared_ptr<smf_subscription>>
      smf_event_subscriptions;

  mutable std::shared_mutex m_scid2smf_context;
  mutable std::shared_mutex m_smf_event_subscriptions;
  // Store promise IDs
  mutable std::shared_mutex m_promises;

  std::map<uint32_t, boost::shared_ptr<boost::promise<nlohmann::json>>>
      promises;

  smf_profile nf_instance_profile;  // SMF profile
  std::string smf_instance_id;      // SMF instance id
  timer_id_t timer_nrf_heartbeat;

  /*
   * Apply the config from the configuration file for DNN pools
   * @return
   */
  int apply_config();

  /*
   * pco_push_protocol_or_container_id
   * @param [protocol_configuration_options_t &] pco
   * @param [pco_protocol_or_container_id_t *const] proc_id
   * @return
   */
  int pco_push_protocol_or_container_id(
      protocol_configuration_options_t& pco,
      pco_protocol_or_container_id_t* const
          poc_id /* STOLEN_REF poc_id->contents*/);

  /**
   * process_pco_request_ipcp
   * @param [protocol_configuration_options_t &] pco_resp
   * @param [pco_protocol_or_container_id_t *const] proc_id
   * @param dnn DNN for DNS selection, use default if not found in config
   * @return
   */
  int process_pco_request_ipcp(
      protocol_configuration_options_t& pco_resp,
      const pco_protocol_or_container_id_t* const poc_id,
      const std::string& dnn);

  /**
   * process_pco_dns_server_request
   * @param [protocol_configuration_options_t &] pco_resp
   * @param [pco_protocol_or_container_id_t *const] proc_id
   * @param dnn DNN for DNS selection, use default if not found in config
   * @return
   */
  int process_pco_dns_server_request(
      protocol_configuration_options_t& pco_resp,
      const pco_protocol_or_container_id_t* const poc_id,
      const std::string& dnn);

  /**
   * process_pco_dns_server_v6_request
   * @param [protocol_configuration_options_t &] pco_resp
   * @param [pco_protocol_or_container_id_t *const] proc_id
   * @param dnn DNN for DNS selection, use default if not found in config
   * @return
   */
  int process_pco_dns_server_v6_request(
      protocol_configuration_options_t& pco_resp,
      const pco_protocol_or_container_id_t* const poc_id,
      const std::string& dnn);

  /*
   * process_pco_link_mtu_request
   * @param [protocol_configuration_options_t &] pco_resp
   * @param [pco_protocol_or_container_id_t *const] proc_id
   * @return
   */
  int process_pco_link_mtu_request(
      protocol_configuration_options_t& pco_resp,
      const pco_protocol_or_container_id_t* const poc_id);

  /*
   * process_pco_p_cscf_request
   * @param [protocol_configuration_options_t &] pco_resp
   * @param [pco_protocol_or_container_id_t *const] proc_id
   * @return
   */
  int process_pco_p_cscf_request(
      protocol_configuration_options_t& pco_resp,
      const pco_protocol_or_container_id_t* const poc_id);

  /*
   * process_pco_p_cscf_v6_request
   * @param [protocol_configuration_options_t &] pco_resp
   * @param [pco_protocol_or_container_id_t *const] proc_id
   * @return
   */
  int process_pco_p_cscf_v6_request(
      protocol_configuration_options_t& pco_resp,
      const pco_protocol_or_container_id_t* const poc_id);

  /*
   * process_pco_selected_bearer_control_mode
   * @param [protocol_configuration_options_t &] pco_resp
   * @param [pco_protocol_or_container_id_t *const] proc_id
   * @return
   */
  int process_pco_selected_bearer_control_mode(
      protocol_configuration_options_t& pco_resp,
      const pco_protocol_or_container_id_t* const poc_id);

 public:
  explicit smf_app(const std::string& config_file);
  smf_app(smf_app const&) = delete;
  virtual ~smf_app();

  void operator=(smf_app const&) = delete;

  /**
   * Start SMF App
   */
  void start();

  /**
   * Stop all the ongoing processes and send NF deregistration towards NRF
   */
  void stop();

  /*
   * Set the association between Seid and SM Context
   * @param [const seid_t &] seid: SessionID
   * @param [std::shared_ptr<smf_context> &] pc : Shared_ptr to a SMF context
   * @return
   */
  void set_seid_2_smf_context(
      const seid_t& seid, std::shared_ptr<smf_context>& pc);

  /*
   * Find SMF context associated with a Session ID
   * @param [const seid_t &] seid: SessionID
   * @param [std::shared_ptr<smf_context> &] pc : Shared_ptr to a SMF context
   * @return bool: True if SMF context found, otherwise return false
   */
  bool seid_2_smf_context(
      const seid_t& seid, std::shared_ptr<smf_context>& pc) const;

  /*
   * Find the SMF context of an N4 response by the transaction of its request.
   * Use it when the response has SEID 0: the UPF sets SEID 0 when it does not
   * know the session (section 7.2.2.4.2@3GPP TS 29.244)
   * @param [const uint64_t &] trxn_id: PFCP transaction ID
   * @param [std::shared_ptr<smf_context> &] pc : Shared_ptr to a SMF context
   * @return bool: True if SMF context found, otherwise return false
   */
  bool trxn_2_smf_context(
      const uint64_t& trxn_id, std::shared_ptr<smf_context>& pc) const;

  /*
   * Delete the SMF Context
   * @param [std::shared_ptr<smf_context> &] pc : Shared_ptr to the SMF context
   * to be deleted
   * @return void
   */
  void delete_smf_context(std::shared_ptr<smf_context> spc);

  /*
   * static_paa_get_free_paa
   * @param [const std::string &] dnn
   * @param [paa_t &] paa
   * @return void
   */
  int static_paa_get_free_paa(const std::string& dnn, paa_t& paa);

  /*
   * static_paa_get_free_paa
   * @param [const std::string &] dnn
   * @param [struct in_addr &] addr
   * @return void
   */
  int static_paa_release_address(const std::string& dnn, struct in_addr& addr);

  /*
   * static_paa_get_num_ipv4_pool
   * @param void
   * @return void
   */
  int static_paa_get_num_ipv4_pool(void);

  /*
   * Get paa pool
   * @param
   * @return pool index
   */
  int static_paa_get_ipv4_pool(
      const int pool_id, struct in_addr* const range_low,
      struct in_addr* const range_high, struct in_addr* const netaddr,
      struct in_addr* const netmask,
      std::vector<struct in_addr>::iterator& it_out_of_nw);

  /*
   * Get pool ID corresponding to an address
   * @param [const struct in_addr &] ue_addr
   * @return pool index
   */
  int static_paa_get_pool_id(const struct in_addr& ue_addr);

  /**
   * process_pco_request
   * @param [const protocol_configuration_options_t &] pco_req
   * @param dnn DNN to lookup DNS server
   * @param [const protocol_configuration_options_t &] pco_resp
   * @param [const protocol_configuration_options_ids_t &] pco_ids
   * @return pool index
   */
  int process_pco_request(
      const protocol_configuration_options_t& pco_req, const std::string& dnn,
      protocol_configuration_options_t& pco_resp,
      protocol_configuration_options_ids_t& pco_ids);

  /*
   * Handle ITTI message (N4 Session Establishment Response)
   * @param [itti_n4_session_modification_response&] sne
   * @return void
   */
  void handle_itti_msg(itti_n4_session_establishment_response& sne);

  /*
   * Handle ITTI message (N4 Session Modification Response)
   * @param [itti_n4_session_modification_response&] snm
   * @return void
   */
  void handle_itti_msg(itti_n4_session_modification_response& snm);

  /*
   * Handle ITTI message (N4 Session Report Request)
   * @param [itti_n4_association_setup_request&] snd
   * @return void
   */
  void handle_itti_msg(itti_n4_session_deletion_response& snd);

  /*
   * Handle ITTI message (N4 Session Report Request)
   * @param [itti_n4_association_setup_request&] snr
   * @return void
   */
  void handle_itti_msg(std::shared_ptr<itti_n4_session_report_request> snr);
  /*
   * Handle ITTI message (Trigger N4 Association with Retry)
   * @param [itti_n4_association_retry&] snf
   * @return void
   */
  void handle_itti_msg(std::shared_ptr<itti_n4_association_retry> snar);

  /*
   * Handle ITTI message (N4 Association Setup Request)
   * @param [itti_n4_association_setup_request&] sna
   * @return void
   */
  void handle_itti_msg(itti_n4_association_setup_request& sna);

  /*
   * Handle ITTI message (N4 Node Failure)
   * @param [itti_n4_node_failure&] snf
   * @return void
   */
  void handle_itti_msg(std::shared_ptr<itti_n4_node_failure> snf);

  /*
   * Handle ITTI message N11 Create SM Context Response to trigger the response
   * to AMF
   * @param [itti_sbi_create_sm_context_response&] snc
   * @return void
   */
  void handle_itti_msg(itti_sbi_create_sm_context_response& snc);

  /*
   * Handle ITTI message N11 Update SM Context Response to trigger the response
   * to AMF
   * @param [itti_sbi_update_sm_context_response&] m
   * @return void
   */
  void handle_itti_msg(itti_sbi_update_sm_context_response& m);

  /*
   * Handle ITTI message N11 Release SM Context Response to trigger the response
   * to AMF
   * @param [itti_sbi_release_sm_context_response&] m
   * @return void
   */
  void handle_itti_msg(itti_sbi_release_sm_context_response& m);

  /*
   * Handle ITTI message from N11 (N1N2MessageTransfer Response)
   * @param [itti_sbi_n1n2_message_transfer_response_status&] snm
   * @return void
   */
  void handle_itti_msg(itti_sbi_n1n2_message_transfer_response_status& snm);

  /*
   * Handle ITTI message from N11 (N1N2 transfer failure notification)
   * @param [itti_sbi_n1n2_message_transfer_failure_notification&] m
   * @return void
   */
  void handle_itti_msg(itti_sbi_n1n2_message_transfer_failure_notification& m);

  /*
   * Queue an N1N2 transfer failure notification to TASK_SMF_APP
   * @param [std::shared_ptr<...>] msg: the notification
   * @return bool: true if queued
   */
  bool trigger_n1n2_failure_notification(
      std::shared_ptr<itti_sbi_n1n2_message_transfer_failure_notification> msg);

  /*
   * Return a paged session whose N1N2 transfer failed to a pageable state
   * @param [const seid_t&] seid: SMF-local SEID of the PDU session
   * @param [uint64_t] trxn_id: transaction ID of the failed paging cycle
   * @param [const std::string&] reason: for the logs
   * @return bool: true if the session was set back to DEACTIVATED
   */
  bool abandon_paging_n2_wait(
      const seid_t& seid, uint64_t trxn_id, const std::string& reason);

  /*
   * Handle ITTI message from N11 (NFRegiser Response)
   * @param [itti_sbi_register_nf_instance_response&] r
   * @return void
   */
  void handle_itti_msg(itti_sbi_register_nf_instance_response& r);

  /*
   * Handle ITTI message from N11 (NFUpdate Response)
   * @param [itti_sbi_update_nf_instance_response&] u
   * @return void
   */
  void handle_itti_msg(itti_sbi_update_nf_instance_response& u);

  /*
   * Handle ITTI message from N11 (NFSubscribeNotify Response)
   * @param [itti_sbi_subscribe_upf_status_notify_response&] u
   * @return void
   */
  void handle_itti_msg(itti_sbi_subscribe_upf_status_notify_response& r);

  void handle_itti_msg(itti_sbi_subscribe_sdm_subscriptions_response& response);

  /*
   * Restore a N4 Session
   * @param [const seid_t &] seid: Session ID to be restored
   * @return void
   */
  void restore_n4_sessions(const seid_t& seid) const;

  /*
   * Generate a Session ID
   * @param [void]
   * @return uint64_t: Return Seid generated
   */
  uint64_t generate_seid();

  /**
   * Generate an TEID
   * @param s
   * @return
   */
  uint32_t generate_teid();

  /**
   * Free a TEID
   * @param fteid
   */
  void free_teid(const uint32_t& teid);

  /*
   * Verify whether a session with a given ID exist
   * @param [const uint64_t &] s: Seid ID
   * @return bool: True if exist, otherwise false
   */
  bool is_seid_n4_exist(const uint64_t& s) const;

  /*
   * Free a Seid by its ID
   * @param [const uint64_t &] s: Seid ID
   * @return void
   */
  void free_seid_n4(const uint64_t& seid);

  /*
   * Generate a SMF Context Reference in a form of string
   * @param [std::string &] smf_ref: Store the generated reference
   * @return void
   */
  void generate_smf_context_ref(std::string& smf_ref);

  /*
   * Generate a SMF Context Reference
   * @param [void]
   * @return the generated reference
   */
  scid_t generate_smf_context_ref();

  /*
   * Generate an Event Exposure Subscription ID
   * @param [void]
   * @return the generated reference
   */
  evsub_id_t generate_ev_subscription_id();

  /*
   * Set the association betwen a SMF Context Reference and a SMF Context
   * @param [const scid_t &] id: SMF Context Reference Id
   * @param [std::shared_ptr<smf_context_ref>] scf: SMF Context
   * @return the generated reference
   */
  void set_scid_2_smf_context(
      const scid_t& id, std::shared_ptr<smf_context_ref> scf);

  /*
   * Find SMF Context Reference by its ID
   * @param [const scid_t &] scid: SM Context Reference ID
   * @return Shared_ptr to a SMF Context Reference if found, otherwise return
   * false
   */
  std::shared_ptr<smf_context_ref> scid_2_smf_context(const scid_t& scid) const;

  /*
   * Verify whether a SMF Context Reference with a given ID exist
   * @param [const scid_t &] scid: SM Context Reference ID
   * @return bool: True if a SMF Context Reference exist, otherwise return false
   */
  bool is_scid_2_smf_context(const scid_t& scid) const;

  /*
   * Get the IDs of the SMF Context References of a PDU session
   * @param [const std::string &] supi: SUPI
   * @param [const pdu_session_id_t &] pid: PDU Session ID
   * @return std::vector<scid_t>: SM Context Reference IDs (empty if none)
   */
  std::vector<scid_t> scids_2_smf_context(
      const std::string& supi, const pdu_session_id_t& pid) const;

  /*
   * Remove a SMF Context Reference, so this ID no longer resolves to a PDU
   * session
   * @param [const scid_t &] scid: SM Context Reference ID
   * @return void
   */
  void remove_scid_2_smf_context(const scid_t& scid);

  /*
   * Find SMF Context Reference by its ID
   * @param [const scid_t &] scid: SM Context Reference ID
   * @param [std::shared_ptr<smf_context_ref> &] scf : Shared_ptr to a SMF
   * Context Reference
   * @return bool: True if SMF Context Reference found, otherwise return false
   */
  bool scid_2_smf_context(
      const scid_t& scid, std::shared_ptr<smf_context_ref>& scf) const;

  /*
   * Verify if SM Context is existed for this Supi
   * @param [std::string] supi
   * @return True if existed, otherwise false
   */
  bool is_supi_2_smf_context(const std::string& supi) const;

  /*
   * Create/Update SMF context with the corresponding supi
   * @param [const std::string&] supi
   * @param [std::shared_ptr<smf_context>] sc Shared_ptr Pointer to an SMF
   * context
   * @return True if existed, otherwise false
   */
  void set_supi_2_smf_context(
      const std::string& supi, std::shared_ptr<smf_context> sc);

  /*
   * Get SM Context
   * @param [std::string] Supi
   * @return Shared pointer to SM context
   */
  std::shared_ptr<smf_context> supi_2_smf_context(
      const std::string& supi) const;

  /*
   * Get number of current SM Contexts
   * @param void
   * @return number of contexts
   */
  uint32_t get_number_contexts() const;

  /*
   * Find the PDU Session with its SCID
   * @param [const scid_t &] scid: SMF Context ID
   * @param [std::shared_ptr<smf_pdu_session> &] sp: pointer to the PDU session
   * @return bool: return true if found, otherwise return false
   */
  bool find_pdu_session(
      const scid_t& scid, std::shared_ptr<smf_pdu_session>& sp) const;

  /*
   * Handle PDUSession_CreateSMContextRequest from AMF
   * @param [std::shared_ptr<itti_sbi_create_sm_context_request>&] Request
   * message
   * @return void
   */
  void handle_pdu_session_create_sm_context_request(
      std::shared_ptr<itti_sbi_create_sm_context_request> smreq);

  /*
   * Handle PDUSession_UpdateSMContextRequest from AMF
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&] Request
   * message
   * @return void
   */
  void handle_pdu_session_update_sm_context_request(
      std::shared_ptr<itti_sbi_update_sm_context_request> smreq);
  /*
   * Handle PDUSession_ReleaseSMContextRequest from AMF
   * @param [std::shared_ptr<itti_sbi_release_sm_context_request>&] Request
   * message
   * @return void
   */
  void handle_pdu_session_release_sm_context_request(
      std::shared_ptr<itti_sbi_release_sm_context_request> smreq);

  /*
   * Handle Event Exposure Msg from AMF
   * @param [std::shared_ptr<itti_sbi_event_exposure_request>&] Request message
   * @return [evsub_id_t] ID of the created subscription
   */
  evsub_id_t handle_event_exposure_subscription(
      std::shared_ptr<itti_sbi_event_exposure_request> msg);

  /*
   * Handle NF status notification (e.g., when an UPF becomes available)
   * @param [std::shared_ptr<itti_sbi_notification_data>& ] msg: message
   * @param [oai::_3gpp::model::ProblemDetails& ] problem_details
   * @param [uint8_t&] http_code
   * @return true if handle sucessfully, otherwise return false
   */
  bool handle_nf_status_notification(
      std::shared_ptr<itti_sbi_notification_data>& msg,
      oai::_3gpp::model::ProblemDetails& problem_details, uint8_t& http_code);

  /*
   * Handle UPF Discovery response
   * @param [std::shared_ptr<itti_sbi_discover_upf_response>&] response
   * @return void
   */
  void handle_itti_msg(itti_sbi_discover_upf_response& response);

  /*
   * Handle SBI API to get SMF configuration (Get SMF configuration)
   * @param [std::shared_ptr<itti_sbi_smf_configuration>&] c
   * @return void
   */
  void handle_sbi_get_configuration(
      std::shared_ptr<itti_sbi_smf_configuration>& c);

  /*
   * Handle SBI API to update SMF conf
   * @param [std::shared_ptr<itti_sbi_update_smf_configuration>&] c
   * @return void
   */
  void handle_sbi_update_configuration(
      std::shared_ptr<itti_sbi_update_smf_configuration>& c);

  /*
   * Get the current SMF's configuration
   * @param [nlohmann::json&]: json_data: Store SMF configuration
   * @return true if success, otherwise return false
   */
  bool read_smf_configuration(nlohmann::json& json_data);

  /*
   * Update SMF configuration
   * @param [nlohmann::json&]: json_data: New SMF configuration
   * @return true if success, otherwise return false
   */
  bool update_smf_configuration(nlohmann::json& json_data);

  /*
   * Trigger pdu session modification
   * @param [const std::string &] supi
   * @param [const std::string &] dnn
   * @param [const pdu_session_id_t] pdu_session_id
   * @param [const snssai_t &] snssai
   * @param [const pfcp::qfi_t &] qfi
   * @return void
   */
  void trigger_pdu_session_modification(
      const std::string& supi, const std::string& dnn,
      const pdu_session_id_t pdu_session_id, const snssai_t& snssai,
      const pfcp::qfi_t& qfi, const uint8_t& http_version);

  /*
   * Check whether SMF uses local configuration instead of retrieving Session
   * Management Data from UDM
   * @param [const std::string&] dnn_selection_mode
   * @return True if SMF uses the local configuration to check the validity of
   * the UE request, False otherwise
   */
  bool use_local_configuration_subscription_data(
      const std::string& dnn_selection_mode);

  /*
   * Verify whether the Session Management Data is existed
   * @param [const std::string&] SUPI
   * @param [const std::string&] DNN
   * @param [const snssai_t&] S-NSSAI
   * @return True if SMF uses the local configuration to check the validity of
   * the UE request, False otherwise
   */
  bool is_supi_dnn_snssai_subscription_data(
      const std::string& supi, const std::string& dnn,
      const snssai_t& snssai) const;

  /*
   * Get the Session Management Subscription data from local configuration
   * @param [const std::string &] SUPI
   * @param [const std::string &] DNN
   * @param [const snssai_t &] S-NSSAI
   * @param [std::shared_ptr<session_management_subscription>] subscription:
   * store subscription data if exist
   * @return True if local configuration for this session management
   * subscription exists, False otherwise
   */
  bool get_session_management_subscription_data(
      const std::string& supi, const std::string& dnn, const snssai_t& snssai,
      std::shared_ptr<session_management_subscription> subscription);

  /*
   * Set the default QoS parameters for the Session Management Subscription in
   * case there is no info from the local configuration file
   * @param [std::shared_ptr<dnn_configuration_t>] dnn_configuration: DNN
   * configuration
   * @return void
   */
  void set_default_qos_parameters(
      std::shared_ptr<dnn_configuration_t>& dnn_configuration);

  /*
   * Verify whether the UE request is valid according to the user subscription
   * and with local policies
   * @param [..]
   * @return True if the request is valid, otherwise False
   */
  bool is_create_sm_context_request_valid() const;

  /*
   * Update PDU session status
   * @param [const scid_t &] id SM Context ID
   * @param [const uint8_t &] status PDU Session Status
   * @return void
   */
  void update_pdu_session_status(const scid_t& id, const uint8_t& status);

  /*
   * Convert N2 Info type representing by a string to  n2_sm_info_type_e
   * @param [const std::string] n2_info_type
   * @return representing of N2 info type in a form of emum
   */
  n2_sm_info_type_e n2_sm_info_type_str2e(
      const std::string& n2_info_type) const;

  /*
   * Update PDU session UpCnxState
   * @param [const scid_t] id SM Context ID
   * @param [const upCnx_state_e] status PDU Session UpCnxState
   * @return void
   */
  void update_pdu_session_upCnx_state(
      const scid_t& scid, const upCnx_state_e& state);

  /*
   * Send again the N1 SM message of a stored Update SM Context Response to the
   * UE, through Namf_Communication_N1N2MessageTransfer (T3591, T3592)
   * @param [const scid_t&] scid: SMF Context ID
   * @param [const std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @param [const std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * n11_msg: stored response with the N1 SM message
   * @return bool: True if the message was handed to TASK_SMF_SBI
   */
  bool resend_n1_sm_message(
      const scid_t& scid, const std::shared_ptr<smf_pdu_session>& sp,
      const std::shared_ptr<itti_sbi_update_sm_context_response>& n11_msg);

  /*
   * will be executed when timer T3591 expires
   * @param [timer_id_t] timer_id
   * @param [scid_t] scid
   * @return void
   */
  void timer_t3591_timeout(timer_id_t timer_id, scid_t scid);

  /*
   * will be executed when timer T3592 expires
   * @param [timer_id_t] timer_id
   * @param [scid_t] scid
   * @return void
   */
  void timer_t3592_timeout(timer_id_t timer_id, scid_t scid);

  /*
   * will be executed when the guard timer of a page expires
   * (PAGING_N2_WAIT_GUARD_SECONDS): rolls the session back to DEACTIVATED if
   * the page still waits for its N2 response
   * @param [timer_id_t] timer_id
   * @param [uint64_t] seid: SMF-local SEID of the PDU session
   * @return void
   */
  void timer_paging_n2_wait_timeout(timer_id_t timer_id, uint64_t seid);

  /*
   * will be executed when NRF Heartbeat timer expires
   * @param [timer_id_t] timer_id
   * @param [uint64_t] arg2_user
   * @return void
   */
  void timer_nrf_heartbeat_timeout(timer_id_t timer_id, uint64_t arg2_user);

  /*
   * will be executed when NRF Registration timer expires
   * @param [timer_id_t] timer_id
   * @param [uint64_t] arg2_user
   * @return void
   */
  void timer_nrf_registration(timer_id_t timer_id, uint64_t arg2_user);

  /*
   * will be executed when NRF subscribe NF notify timer expires
   * @param [timer_id_t] timer_id
   * @param [uint64_t] arg2_user
   * @return void
   */
  void timer_nrf_subscribe_notify(timer_id_t timer_id, uint64_t arg2_user);

  /*
   * will be executed when NRF Deregistration timer expires
   * @param [timer_id_t] timer_id
   * @param [uint64_t] arg2_user
   * @return void
   */
  void timer_nrf_deregistration(timer_id_t timer_id, uint64_t arg2_user);

  /*
   * To start an association with a UPF (SMF-initiated association)
   * @param [const pfcp::node_id_t] node_id: UPF Node ID
   * @return void
   */
  void start_upf_association(oai::config::smf::upf& upf_cfg);

  /*
   * To subscribe to UPF event notification
   * @param void
   * @return void
   */
  void start_nf_discovery();

  /*
   * Process UPF profile received from NRF
   * @param [const oai::_3gpp::model::NFProfile] upf_profile: Profile of an UPF
   * Node
   * @return void
   */
  bool process_upf_profile(const oai::_3gpp::model::NFProfile& upf_profile);

  /*
   * To store a promise of a SBI Server response message to be
   * triggered when the result is ready
   * @param [uint32_t] id: promise id
   * @param [boost::shared_ptr<
   * boost::promise<nlohmann::json> >&] p: pointer to
   * the promise
   * @return void
   */
  void add_promise(
      uint32_t id, boost::shared_ptr<boost::promise<nlohmann::json>>& p);

  /*
   * To generate promise ID across SMF components
   * @param void
   * @return generated ID
   */
  static uint64_t generate_promise_id() {
    return oai::utils::uint_uid_generator<uint64_t>::get_instance().get_uid();
  }

  /*
   * To trigger the response to the HTTP server by set the value of the
   * corresponding promise to ready
   * @param [const uint32_t &] http_code: Status code of HTTP response
   * @param [const uint8_t&] cause: Error cause
   * @param [const std::string &] n1_sm_msg: N1 SM message
   * @param [uint32_t &] promise_id: Promise Id
   * @return void
   */
  void trigger_create_context_error_response(
      const uint32_t& http_code, const uint8_t& cause,
      const std::string& n1_sm_msg, uint32_t& promise_id);

  /*
   * To trigger the response to the HTTP server by set the value of the
   * corresponding promise to ready
   * @param [const uint32_t &] http_code: Status code of HTTP response
   * @param [const uint8_t &] cause: Error cause
   * @param [uint32_t &] promise_id: Promise Id
   * @return void
   */
  void trigger_update_context_error_response(
      const uint32_t& http_code, const uint8_t& cause, uint32_t& promise_id);

  /*
   * To trigger the response to the HTTP server by set the value of the
   * corresponding promise to ready
   * @param [const uint32_t &] http_code: Status code of HTTP response
   * @param [const uint8_t &] cause: Error cause
   * @param [std::vector<RuleReport>]  rule_reports: Rule Report
   * @param [std::vector<SessionRuleReport>] sess_rule_reports:
   * Session Rule Report
   * @param [uint32_t &] promise_id: Promise Id
   * @return void
   */
  void trigger_sm_policy_update_notify_error_response(
      const uint32_t& http_code, const uint8_t& cause,
      const std::vector<RuleReport>& rule_reports,
      const std::vector<SessionRuleReport>& sess_rule_reports,
      uint32_t& promise_id);

  /*
   * To trigger the response to the HTTP server by set the value of the
   * corresponding promise to ready
   * @param [const uint32_t &] http_code: Status code of HTTP response
   * @param [const uint8_t &] cause: cause
   * @param [const std::string &] n1_sm_msg: N1 SM message
   * @param [uint32_t &] promise_id: Promise Id
   * @return void
   */
  void trigger_update_context_error_response(
      const uint32_t& http_code, const uint8_t& cause,
      const std::string& n1_sm_msg, uint32_t& promise_id);

  /*
   * Make the future ready by setting the value of the corresponding promise to
   * ready
   * @param [const nlohmann::json&] json_value: value in JSON format
   * @param [uint32_t &] promise_id: Promise Id
   * @return void
   */
  void make_future_ready(const nlohmann::json& json_value, uint32_t& pid);

  /*
   * To trigger the response to the HTTP server by set the value of the
   * corresponding promise to ready
   * @param [const uint32_t &] http_code: Status code of HTTP response
   * @param [uint32_t &] promise_id: Promise Id
   * @param [uint8_t] msg_type: Type of HTTP message (Create/Update/Release)
   * @return void
   */
  void trigger_http_response(
      const uint32_t& http_code, uint32_t& promise_id, uint8_t msg_type);

  /*
   * To trigger the session create sm context response by set the value of the
   * corresponding promise to ready
   * @param [pdu_session_create_sm_context_response&] sm_context_response:
   * response message
   * @param [uint32_t &] promise_id: Promise Id
   * @return void
   */
  void trigger_session_create_sm_context_response(
      pdu_session_create_sm_context_response& sm_context_response,
      uint32_t& pid);

  /*
   * To trigger the session update sm context response by set the value of the
   * corresponding promise to ready
   * @param [pdu_session_update_sm_context_response&] sm_context_response:
   * response message
   * @param [uint32_t &] promise_id: Promise Id
   * @return void
   */
  void trigger_session_update_sm_context_response(
      pdu_session_update_sm_context_response& sm_context_response,
      uint32_t& pid);

  void reply_with_pdu_session_establishment_reject(
      pdu_session_msg& msg, std::string& n1_sm_message, uint8_t sm_cause,
      const uint32_t& http_code, const uint8_t& cause, uint32_t& promise_id);

  void trigger_session_update_sm_association_response(
      pdu_session_sm_policy_update_notify_response& sm_context_response,
      uint32_t& pid);
  /*
   * Add an Event Subscription to the list
   * @param [const evsub_id_t&] sub_id: Subscription ID
   * @param [smf_event_t] ev: Event type
   * @param [std::shared_ptr<smf_subscription>] ss: a shared pointer stored
   * information of the subscription
   * @return void
   */
  void add_event_subscription(
      evsub_id_t sub_id, smf_event_t ev, std::shared_ptr<smf_subscription> ss);

  /*
   * Remove every event subscription held under this subscription ID
   * @param [const evsub_id_t&] sub_id: Subscription ID
   * @return true if at least one subscription was removed
   */
  bool remove_event_subscription(const evsub_id_t& sub_id);

  /*
   * Get a list of subscription associated with a particular event
   * @param [smf_event_t] ev: Event type
   * @param [std::vector<std::shared_ptr<smf_subscription>>&] subscriptions:
   * store the list of the subscription associated with this event type
   * @return void
   */
  void get_ee_subscriptions(
      smf_event_t ev,
      std::vector<std::shared_ptr<smf_subscription>>& subscriptions);

  /*
   * Get a list of subscription associated with a particular event
   * @param [evsub_id_t] sub_id: Subscription ID
   * @param [std::vector<std::shared_ptr<smf_subscription>>&] subscriptions:
   * store the list of the subscription associated with this event type
   * @return void
   */
  void get_ee_subscriptions(
      evsub_id_t sub_id,
      std::vector<std::shared_ptr<smf_subscription>>& subscriptions);

  /*
   * Get a list of subscription associated with a particular event
   * @param [smf_event_t] ev: Event type
   * @param [std::string] supi: SUPI
   * @param [pdu_session_id_t] pdu_session_id: PDU Session ID
   * @param [std::vector<std::shared_ptr<smf_subscription>>&] subscriptions:
   * store the list of the subscription associated with this event type
   * @return void
   */
  void get_ee_subscriptions(
      smf_event_t ev, std::string supi, pdu_session_id_t pdu_session_id,
      std::vector<std::shared_ptr<smf_subscription>>& subscriptions);

  /*
   * Generate a random UUID for SMF instance
   * @param [void]
   * @return void
   */
  void generate_uuid();

  /*
   * Generate a SMF profile for this instance
   * @param [void]
   * @return void
   */
  void generate_smf_profile();

  /*
   * Trigger NF instance registration to NRF
   * @param [void]
   * @return void
   */
  void register_to_nrf();

  /*
   * Send request to N11 task to trigger NF instance deregistration to NRF
   * @param [void]
   * @return void
   */
  void deregister_to_nrf();

  /*
   * Send request to N11 task to trigger NFSubscribeStatus to NRF
   * @param [void]
   * @return void
   */
  void trigger_upf_status_notification_subscribe();

  /*
   * Send request to N11 task to trigger UPF Discovery to NRF
   * @param [void]
   * @return void
   */
  void trigger_upf_discovery();

  /*
   * Get the SMF instance ID
   * @param [void]
   * @return SMF instance ID
   */
  std::string get_smf_instance_id() const;

  bool get_sm_data(
      const std::string& supi, const std::string& dnn, const snssai_t& snssai,
      std::shared_ptr<session_management_subscription>& subscription,
      plmn_t plmn);

  void subscribe_sdm_subscriptions(
      const std::string& supi, const std::string& dnn, const snssai_t& snssai,
      plmn_t plmn);
  /*
   * Get a unique key from <DNN, SNSSAI>
   * @param [const std::string&] dnn: DNN
   * @param [const oai::_3gpp::model::Snssai&] snssai
   * @param [std::string] key: generated key
   * @return void
   */
  void get_dnn_snssai_key(
      const std::string& dnn, const oai::_3gpp::model::Snssai& snssai,
      std::string& key);
};
}  // namespace oai::app::smf
#include "smf_config.hpp"

#endif /* FILE_SMF_APP_HPP_SEEN */
