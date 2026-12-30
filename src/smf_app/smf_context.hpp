/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_SMF_CONTEXT_HPP_SEEN
#define FILE_SMF_CONTEXT_HPP_SEEN

#include <chrono>
#include <map>
#include <memory>
#include <shared_mutex>
#include <utility>
#include <vector>

#include "3gpp_24.008.h"
#include "3gpp_29.244.h"
#include "3gpp_29.502.h"
#include "3gpp_29.503.h"
#include "Nas5gsmMessage.hpp"
#include "QosRule.hpp"
#include "SessionAmbr.hpp"
#include "SmfRegistration.h"
#include "common_root_types.h"
#include "itti.hpp"
#include "msg_pfcp.hpp"
#include "session_handler.hpp"
#include "smf_event.hpp"
#include "smf_n7.hpp"
#include "smf_pfcp_association.hpp"
#include "smf_procedure.hpp"
#include "uint_generator.hpp"
#include "SdmSubscription.h"

using namespace boost::placeholders;

namespace oai::app::smf {

class smf_pdu_session : public std::enable_shared_from_this<smf_pdu_session> {
 public:
  smf_pdu_session() : m_pdu_session_mutex() { clear(); }

  smf_pdu_session(pdu_session_id_t psi)
      : pdu_session_id(psi), m_pdu_session_mutex(), ipv4_frame_route() {
    ipv4                               = false;
    ipv6                               = false;
    ipv4_address.s_addr                = INADDR_ANY;
    ipv6_address                       = in6addr_any;
    released                           = false;
    dnn                                = {};
    amf_addr                           = {};
    amf_status_uri                     = {};
    snssai                             = {};
    pdu_session_type                   = {};
    seid                               = 0;
    up_fseid                           = {};
    default_qfi.qfi                    = NO_QOS_FLOW_IDENTIFIER_ASSIGNED;
    pdu_session_status                 = pdu_session_status_t::Inactive;
    upCnx_state                        = upCnx_state_e::UPCNX_STATE_DEACTIVATED;
    ho_state                           = ho_state_e::HO_STATE_NONE;
    timer_T3590                        = ITTI_INVALID_TIMER_ID;
    timer_T3591                        = ITTI_INVALID_TIMER_ID;
    timer_T3592                        = ITTI_INVALID_TIMER_ID;
    number_of_supported_packet_filters = 0;
    maximum_number_of_supported_packet_filters = 0;
    number_retransmission_T3591                = 0;
    number_retransmission_T3592                = 0;
    resources_deallocated                      = false;
    n4_procedures_in_flight                    = 0;
    n4_in_flight_since                         = {};
    paging_in_flight                           = false;
    paging_armed                               = false;
    paging_stage                               = paging_stage_e::IDLE;
    paging_trxn_id                             = 0;
    paging_n2_wait_timer                       = ITTI_INVALID_TIMER_ID;
  }

  void clear() {
    ipv4                  = false;
    ipv6                  = false;
    ipv4_address.s_addr   = INADDR_ANY;
    ipv6_address          = in6addr_any;
    released              = false;
    resources_deallocated = false;
    pdu_session_id        = 0;
    dnn                   = {};
    snssai                = {};
    amf_addr              = {};
    amf_status_uri        = {};
    pdu_session_type      = {};
    ipv4_frame_route.clear();
    seid                        = 0;
    up_fseid                    = {};
    default_qfi.qfi             = NO_QOS_FLOW_IDENTIFIER_ASSIGNED;
    pdu_session_status          = pdu_session_status_t::Inactive;
    upCnx_state                 = upCnx_state_e::UPCNX_STATE_DEACTIVATED;
    ho_state                    = ho_state_e::HO_STATE_NONE;
    timer_T3590                 = ITTI_INVALID_TIMER_ID;
    timer_T3591                 = ITTI_INVALID_TIMER_ID;
    timer_T3592                 = ITTI_INVALID_TIMER_ID;
    number_retransmission_T3591 = 0;
    number_retransmission_T3592 = 0;
    n4_procedures_in_flight     = 0;
    n4_in_flight_since          = {};
    paging_in_flight            = false;
    paging_armed                = false;
    paging_stage                = paging_stage_e::IDLE;
    paging_trxn_id              = 0;
    paging_n2_wait_timer        = ITTI_INVALID_TIMER_ID;
  }

  smf_pdu_session(smf_pdu_session& b) = delete;

  void get_pdu_session_id(uint32_t& psi) const;
  uint32_t get_pdu_session_id() const;

  /*
   * Set UE Address for this session
   * @param [paa_t &] paa: PAA
   * @return void
   */
  void set(const paa_t& paa);

  /*
   * Get UE Address of this session
   * @param [paa_t &] paa: PAA
   * @return void
   */
  void get_paa(paa_t& paa);

  /*
   * Set current status of PDU Session
   * @param [const uint8_t &] status: status to be set
   * @return void
   */
  void set_pdu_session_status(const uint8_t& status);

  /*
   * Get current status of PDU Session
   * @param void
   * @return uint8_t: status of PDU session
   */
  uint8_t get_pdu_session_status() const;

  /*
   * Set upCnxState for a N3 Tunnel
   * @param [upCnx_state_e&] state: new state of the N3 tunnel
   * @return void
   */
  void set_upCnx_state(const upCnx_state_e& state);

  /*
   * Get upCnxState of a N3 Tunnel
   * @param void
   * @return upCnx_state_e: current state of this N3 tunnel
   */
  upCnx_state_e get_upCnx_state() const;

  /*
   * Registers one more N4 procedure in flight for this PDU session and
   * refreshes the in-flight timestamp. Saturates at UINT16_MAX.
   * @param void
   * @return void
   */
  void n4_in_flight_inc();

  /*
   * Unregisters one N4 procedure in flight for this PDU session. Saturates
   * at 0.
   * @param void
   * @return void
   */
  void n4_in_flight_dec();

  /*
   * Gets the number of N4 procedures currently in flight for this session
   * @param void
   * @return uint16_t: the number of registered N4 procedures
   */
  uint16_t get_n4_in_flight() const;

  /*
   * Whether N4 procedures are in flight and the newest of them was
   * registered at least PAGING_STALE_SECONDS ago
   * @param void
   * @return bool: true if every N4 procedure in flight is stale
   */
  bool n4_in_flight_is_stale() const;

  /*
   * Compare-and-set taking the session from idle and pageable to paging:
   * requires DEACTIVATED, stage IDLE, no page in flight and no N4 procedure
   * in flight. Sets stage AWAITING_UPLINK_N4_RSP.
   * @param void
   * @return bool: true if this caller now owns the paging procedure
   */
  bool try_begin_paging();

  /*
   * Publishes, in a single locked transition, the state the N1N2 message
   * transfer is sent under: ACTIVATING and stage AWAITING_N2_SETUP_RSP.
   * @param void
   * @return bool: true if the transition was taken
   */
  bool commit_paging_activating();

  /*
   * Publishes, in a single locked transition, the end state of a successful
   * page: ACTIVATED, stage IDLE, nothing in flight, nothing armed.
   * @param void
   * @return void
   */
  void commit_paging_activated();

  /*
   * Compare-and-set gating the processing of a PDU_RES_SETUP_RSP. Accepts
   * only from stage IDLE (ordinary UE-triggered service request) or
   * AWAITING_N2_SETUP_RSP (the answer to a page), and takes
   * AWAITING_DOWNLINK_N4_RSP when a paging rule is armed.
   * @param [bool&] n4_busy: out, set under the same lock as the test, true
   * only when an N4 procedure of the paging procedure itself is outstanding
   * @return bool: true if the caller may proceed
   */
  bool try_begin_activation(bool& n4_busy);

  /*
   * Abandons a paging procedure (failure paths)
   * @param [bool] keep_armed: true to leave the paging rule armed on the UPF
   * @return void
   */
  void end_paging(bool keep_armed);

  /*
   * If the session waits for the N2 setup response of paging cycle trxn_id,
   * sets it DEACTIVATED and IDLE. paging_in_flight stays set until the caller
   * calls end_paging().
   * @param [uint64_t] trxn_id: transaction ID of the failed paging cycle
   * @return bool: true if the caller must finish the clean-up
   */
  bool try_abandon_paging_n2_wait(uint64_t trxn_id);

  /*
   * If the session is ACTIVATING outside any paging cycle (stage IDLE, so a
   * UE-triggered service request), sets it back to DEACTIVATED. Used when the
   * NG-RAN fails the setup of the user plane.
   * @param void
   * @return bool: true if the transition was taken
   */
  bool try_abandon_service_request_activation();

  /*
   * Get the stage of the paging procedure
   * @param void
   * @return paging_stage_e: current stage
   */
  paging_stage_e get_paging_stage() const;

  /*
   * Whether the paging PDR and FAR are currently armed on the UPF
   * @param void
   * @return bool: true if armed
   */
  bool is_paging_armed() const;

  /*
   * Set whether the paging PDR and FAR are armed on the UPF
   * @param [bool] armed: new value
   * @return void
   */
  void set_paging_armed(bool armed);

  /*
   * Set the transaction ID of the running paging procedure
   * @param [uint64_t] trxn_id: transaction ID
   * @return void
   */
  void set_paging_trxn_id(uint64_t trxn_id);

  /*
   * Get the transaction ID of the running paging procedure
   * @param void
   * @return uint64_t: transaction ID
   */
  uint64_t get_paging_trxn_id() const;

  /*
   * Stores the guard timer of the page that waits for its N2 response
   * (PAGING_N2_WAIT_GUARD_SECONDS), if paging cycle trxn_id still does. The
   * timer is removed when the cycle leaves AWAITING_N2_SETUP_RSP.
   * @param [timer_id_t] timer_id: the armed timer
   * @param [uint64_t] trxn_id: transaction ID of the paging cycle
   * @return bool: false if the cycle has already moved on; the caller then
   * removes the timer
   */
  bool set_paging_n2_wait_timer(timer_id_t timer_id, uint64_t trxn_id);

  /*
   * Claims an expired guard timer: if timer_id is the one stored, clears it
   * and returns the transaction ID of the paging cycle it guards.
   * @param [timer_id_t] timer_id: the expired timer
   * @param [uint64_t&] trxn_id: out, transaction ID of the guarded cycle
   * @return bool: true if timer_id was the current guard timer
   */
  bool take_paging_n2_wait_timer(timer_id_t timer_id, uint64_t& trxn_id);

  /*
   * Set HOState of a PDU Session
   * @param [ho_state_e&] state: new HO State for the PDU Session
   * @return void
   */
  void set_ho_state(const ho_state_e& state);

  /*
   * Get HOState of a PDU Session
   * @param void
   * @return ho_state_e: current state of this PDU Session
   */
  ho_state_e get_ho_state() const;

  // deallocate_ressources is for releasing related-resources prior to the
  // deletion of objects since shared_ptr is actually heavy used for handling
  // objects, deletion of object instances cannot be always guaranteed when
  // removing them from a collection, so that is why actually the deallocation
  // of resources is not done in the destructor of objects.
  void deallocate_ressources(const std::string& dnn);

  /*
   * Terminate the SM Policy Association this session holds at the PCF, as
   * required by 3GPP TS 29.512 section 4.2.5.2. Takes ownership of policy_ptr
   * before sending, so that the DELETE is sent at most once however many
   * teardown paths reach this session. A no-op when the session has no
   * association, which is the case when no PCF was selected for it.
   */
  void terminate_policy_association();

  /*
   * Represent PDU Session as string to be printed
   * @param void
   * @return void
   */
  std::string toString() const;

  /*
   * Set a value to SEID
   * @param [const uint64_t &] seid: value to be set
   * @return void
   */
  void set_seid(const uint64_t& seid);

  /*
   * Get PDN Type of this PDU session
   * @param void
   * @return pdu_session_type_t: PDN Type
   */
  pdu_session_type_t get_pdu_session_type() const;

  std::shared_ptr<session_handler> get_session_handler() const;

  /*
   * Get DNN associated with this PDU Session
   * @param void
   * @return std::string: DNN
   */
  std::string get_dnn() const;

  /*
   * Set DNN associated with this PDU Session
   * @param [const std::string&] d: DNN
   * @return void
   */
  void set_dnn(const std::string& d);

  const std::vector<pfcp::framed_route_t>& get_ipv4_frame_route() const;

  void add_ipv4_frame_route(const pfcp::framed_route_t& framed_route);

  /*
   * Get SNSSAI associated with this PDU Session
   * @param void
   * @return snssai_t: SNSSAI
   */
  snssai_t get_snssai() const;

  /*
   * Set SNSSAI associated with this PDU Session
   * @param [const snssai_t&] s: SNSSAI
   * @return void
   */
  void set_snssai(const snssai_t s);

  /*
   * Set AMF Addr of the serving AMF
   * @param [const std::string&] addr: AMF Addr in string representation
   * @return void
   */
  void set_amf_addr(const std::string& addr);

  /*
   * Get AMF Addr of the serving AMF (in string representation)
   * @param [std::string&] addr: store AMF IP Addr
   * @return void
   */
  void get_amf_addr(std::string& addr) const;

  /*
   * Get AMF Addr of the serving AMF (in string representation)
   * @param void
   * @return string: AMF IP Addr
   */
  std::string get_amf_addr() const;

  /*
   * Set the URI of AMF for receiving context status update
   * @param [const std::string&] status_uri: AMF's URI
   * @return void
   */
  void set_amf_status_uri(const std::string& status_uri);

  /*
   * Get the URI of AMF for receiving context status update
   * @param [std::string&] status_uri: AMF's URI
   * @return void
   */
  void get_amf_status_uri(std::string& status_uri) const;

  /*
   * Get the URI of AMF for receiving context status update
   * @param void
   * @return string
   */
  std::string get_amf_status_uri() const;

  void set_pending_n11_msg(const std::shared_ptr<itti_sbi_msg>& msg);
  void get_pending_n11_msg(std::shared_ptr<itti_sbi_msg>& msg) const;
  void set_number_retransmission_T3591(const uint8_t& n);
  void get_number_retransmission_T3591(uint8_t& n) const;
  uint8_t get_number_retransmission_T3591() const;

  void set_number_retransmission_T3592(const uint8_t& n);
  void get_number_retransmission_T3592(uint8_t& n) const;
  uint8_t get_number_retransmission_T3592() const;

 public:
  bool ipv4;                            // IPv4 Addr
  struct in_addr ipv4_address;          // IPv4 Addr
  bool ipv6;                            // IPv6 prefix
  struct in6_addr ipv6_address;         // IPv6 prefix
  pdu_session_type_t pdu_session_type;  // IPv4, IPv6, IPv4v6 or Non-IP

  bool released;  // release session request

  // Set once deallocate_ressources() has run, so that a second call is a no-op.
  // clear() resets it, which is why deallocate_ressources() sets it after
  // calling clear() rather than before.
  bool resources_deallocated;

  std::vector<pfcp::framed_route_t> ipv4_frame_route;

  std::shared_ptr<::oai::app::smf::n7::policy_association> policy_ptr;

  uint32_t pdu_session_id;
  std::string dnn;  // associated DNN
  snssai_t snssai;  // associated SNSSAI

  uint32_t
      urr_Id;  // We maintain URR ID to reuse for DL PDR (session modification)

  std::string nwi_access;  // associated nwi_access
  std::string nwi_core;    // associated nwi_core

  std::shared_ptr<session_handler> m_session_handler;

  uint8_t pdu_session_status;
  upCnx_state_e
      upCnx_state;  // N3 tunnel status (ACTIVATED, DEACTIVATED, ACTIVATING)
  // Number of smf_session_procedures currently registered for this PDU
  // session. A count rather than a flag: every completion decrements it, but
  // an orphaned registration is never unwound and raises a permanent floor
  // the count can no longer fall below.
  uint16_t n4_procedures_in_flight;
  // Refreshed on every increment, not only on the 0 -> 1 edge: a timestamp
  // pinned at the moment of a loss would make later N4 work read as stale.
  std::chrono::steady_clock::time_point n4_in_flight_since;
  bool paging_in_flight;  // a network-triggered service request is running
  bool paging_armed;      // the paging PDR and FAR are live on the UPF
  paging_stage_e paging_stage;
  uint64_t paging_trxn_id;
  // Guard timer of the AWAITING_N2_SETUP_RSP stage, ITTI_INVALID_TIMER_ID when
  // none is armed
  timer_id_t paging_n2_wait_timer;
  ho_state_e ho_state;
  timer_id_t timer_T3590;
  timer_id_t timer_T3591;
  timer_id_t timer_T3592;

  pfcp::qfi_t default_qfi;  // Default QFI for this session

  // TODO [STORAGE]: Add Storage Integration
  // Storage and Persistence
  //   std::shared_ptr<SmPolicyDecision> m_current_policy_decision;
  //   - Store current policy decision from PCF
  //   - Used for delta computation (Phase 1)
  //   - Persisted to storage backend [TS 23.501 Annex C]
  //
  //   uint32_t m_policy_decision_version;
  //   - Version number for policy decision
  //   - Incremented on each update
  //   - Used for optimistic locking and rollback
  //
  // Required Methods for Storage [TS 23.501 §4.2.5, TS 29.500 §6.5.3.1]:
  //   bool persist_to_storage();
  //   - Store session state to configured backend (DB/Cache/UDSF)
  //   - Call storage->store_session_snapshot() [TS 23.501 Annex C]
  //   - Return true on success
  //
  //   bool restore_from_storage();
  //   - Restore session state from storage on SMF restart
  //   - Called during SMF restart/recovery [TS 23.502 §4.2.2.2.2]
  //   - Reconstruct QoS flows and policy decisions

  // 5GSM parameters and capabilities
  uint8_t maximum_number_of_supported_packet_filters;
  // TODO: 5GSM Capability (section 9.11.4.1@3GPP TS 24.501 V16.1.0)
  // TODO: Integrity protection maximum data rate (section 9.11.4.7@@3GPP
  // TS 24.501 V16.1.0)
  uint8_t
      number_of_supported_packet_filters;  // number_of_supported_packet_filters

  // PFCP related members
  // PFCP Session
  uint64_t seid;
  pfcp::fseid_t up_fseid;
  //
  // Shared lock
  mutable std::shared_mutex m_pdu_session_mutex;

 private:
  std::shared_ptr<itti_sbi_msg> pending_n11_msg;
  uint8_t number_retransmission_T3591;
  uint8_t number_retransmission_T3592;

  std::string amf_status_uri;
  std::string amf_addr;
};

class session_management_subscription {
 public:
  session_management_subscription(snssai_t snssai)
      : single_nssai(snssai), dnn_configurations(), m_mutex() {}

  /*
   * Insert a DNN configuration into the subscription
   * @param [std::string] dnn
   * @param [std::shared_ptr<dnn_configuration_t> &] dnn_configuration
   * @return void
   */
  void insert_dnn_configuration(
      const std::string& dnn,
      std::shared_ptr<dnn_configuration_t>& dnn_configuration);

  /*
   * Find a DNN configuration
   * @param [std::string] dnn
   * @param [std::shared_ptr<dnn_configuration_t> &] dnn_configuration
   * @return void
   */
  void find_dnn_configuration(
      const std::string& dnn,
      std::shared_ptr<dnn_configuration_t>& dnn_configuration) const;

  /*
   * Verify whether DNN configuration with a given DNN exist
   * @param [std::string &] dnn
   * @return bool: return true if the configuration exist, otherwise return
   * false
   */
  bool dnn_configuration(const std::string& dnn) const;

 private:
  snssai_t single_nssai;
  std::map<std::string, std::shared_ptr<dnn_configuration_t>>
      dnn_configurations;  // dnn <->dnn_configuration

  // Shared lock
  mutable std::shared_mutex m_mutex;
};

class smf_context : public std::enable_shared_from_this<smf_context> {
 public:
  smf_context()
      : m_context(),
        m_pdu_sessions_mutex(),
        pdu_sessions(),
        pending_procedures(),
        dnn_subscriptions(),
        event_sub(),
        plmn(),
        m_sdm_subscriptions() {
    amf_id     = {};
    target_amf = {};
    // Subscribe to SM Context Status Change
    sm_context_status_connection =
        event_sub.subscribe_sm_context_status(boost::bind(
            &smf_context::handle_sm_context_status_change, this, _1, _2));
    // Subscribe to PDU Session Release (event exposure)
    ee_pdu_session_release_connection =
        event_sub.subscribe_ee_pdu_session_release(boost::bind(
            &smf_context::handle_ee_pdu_session_release, this, _1, _2));

    // Subscribe to UE IP Change Event
    ee_ue_ip_change_connection = event_sub.subscribe_ee_ue_ip_change(
        boost::bind(&smf_context::handle_ue_ip_change, this, _1, _2));

    // Subscribe to PLMN Change Event
    ee_plmn_change_connection = event_sub.subscribe_ee_plmn_change(
        boost::bind(&smf_context::handle_plmn_change, this, _1, _2));

    // Subscribe to DDDS event
    ee_ddds_connection = event_sub.subscribe_ee_ddds(
        boost::bind(&smf_context::handle_ddds, this, _1, _2));

    // Subscribe to QoS Monitoring Event
    ee_qos_monitoring_connection = event_sub.subscribe_ee_qos_monitoring(
        boost::bind(&smf_context::handle_qos_monitoring, this, _1, _2, _3));

    // Subscribe to PDU SESSION ESTABLISHMENT event
    ee_pdusesest = event_sub.subscribe_ee_pdusesest(
        boost::bind(&smf_context::handle_pdusesest, this, _1, _2));

    // Subscribe to FlexCN event
    ee_flexcn = event_sub.subscribe_ee_flexcn_event(
        boost::bind(&smf_context::handle_flexcn_event, this, _1, _2));
  }

  smf_context(smf_context& b) = delete;

  virtual ~smf_context() {
    Logger::smf_app().debug("Delete SMF Context instance...");
    // Disconnect the boost connection
    if (sm_context_status_connection.connected())
      sm_context_status_connection.disconnect();
    if (ee_pdu_session_release_connection.connected())
      ee_pdu_session_release_connection.disconnect();
    if (ee_ue_ip_change_connection.connected())
      ee_ue_ip_change_connection.disconnect();
    if (ee_plmn_change_connection.connected())
      ee_plmn_change_connection.disconnect();
    if (ee_qos_monitoring_connection.connected())
      ee_qos_monitoring_connection.disconnect();
    if (ee_ddds_connection.connected()) ee_ddds_connection.disconnect();
    if (ee_pdusesest.connected()) ee_pdusesest.disconnect();
    if (ee_flexcn.connected()) ee_flexcn.disconnect();
  }

  /*
   * Insert a procedure to be processed
   * @param [std::shared_ptr<smf_procedure> &] sproc: procedure to be processed
   * @return void
   */
  void insert_procedure(std::shared_ptr<smf_procedure>& sproc);

  /*
   * Find a with its transaction ID
   * @param [const uint64_t &] trxn_id: Transaction ID
   * @param [std::shared_ptr<smf_procedure> &] proc: Stored procedure if found
   * @return void
   */
  bool find_procedure(
      const uint64_t& trxn_id, std::shared_ptr<smf_procedure>& proc);

  /*
   * Remove a procedure from the list
   * @param [smf_procedure *] sproc: procedure to be removed
   * @return void
   */
  void remove_procedure(smf_procedure* proc);

  /*
   * Time out the N4 procedures of a PDU session when all of them are stale:
   * they are unregistered, so a late response to them is discarded
   * @param [const std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return void
   */
  void remove_stale_n4_procedures(const std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle N4 message (session establishment response) from UPF
   * @param [itti_n4_session_establishment_responset&]
   * @return void
   */
  void handle_itti_msg(itti_n4_session_establishment_response&);

  /*
   * Handle N4 message (session modification response) from UPF
   * @param [itti_n4_session_modification_response&]
   * @return void
   */
  void handle_itti_msg(itti_n4_session_modification_response&);

  /*
   * Handle N4 message (session deletion response) from UPF
   * @param [itti_n4_session_deletion_response&]
   * @return void
   */
  void handle_itti_msg(itti_n4_session_deletion_response&);

  /*
   * Handle N4 message (session report) from UPF
   * @param [itti_n4_session_report_request&]
   * @return void
   */
  void handle_itti_msg(std::shared_ptr<itti_n4_session_report_request>&);

  /*
   * Handle messages from AMF (e.g., PDU_SESSION_CreateSMContextRequest)
   * @param [std::shared_ptr<itti_sbi_create_sm_context_request] smreq Request
   * message
   * @return void
   */
  void handle_pdu_session_create_sm_context_request(
      std::shared_ptr<itti_sbi_create_sm_context_request> smreq);
  /*
   * Handle messages from AMF (e.g., PDU_SESSION_UpdateSMContextRequest)
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request] smreq Request
   * message
   * @return void
   */
  bool handle_pdu_session_update_sm_context_request(
      std::shared_ptr<itti_sbi_update_sm_context_request> smreq);

  /*
   * Handle messages from AMF (e.g., PDU_SESSION_ReleaseSMContextRequest)
   * @param [std::shared_ptr<itti_sbi_release_sm_context_request] smreq Request
   * message
   * @return void
   */
  void handle_pdu_session_release_sm_context_request(
      std::shared_ptr<itti_sbi_release_sm_context_request> smreq);

  /*
   * Release a PDU session that the UE and the RAN may still have
   * (network-requested PDU session release, section 4.3.4.2@3GPP TS 23.502):
   * send the PDU Session Release Command (and the N2 resource release if the
   * RAN has the user plane) through Namf_Communication_N1N2MessageTransfer,
   * and start T3592. The session is then released by the PDU Session Release
   * Complete or by the last expiry of T3592.
   * @param [const std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @param [const scid_t&] scid: SMF Context ID
   * @param [bool] an_has_user_plane: the RAN has the user plane of this
   * session, so send the N2 resource release too
   * @return void
   */
  void release_pdu_session_network_requested(
      const std::shared_ptr<smf_pdu_session>& sp, const scid_t& scid,
      bool an_has_user_plane);

  /*
   * Handle network-requested session modification (SMF, AN, AMF -requested)
   * @param [std::shared_ptr<itti_nx_trigger_pdu_session_modification] msg:
   * Request message
   * @return void
   */
  void handle_pdu_session_modification_network_requested(
      std::shared_ptr<itti_nx_trigger_pdu_session_modification> msg);

  /*
   * Handle PDU Session Modification Request
   * @param [std::shared_ptr<oai::nas::Nas5gsmMessage>&] nas_message: NAS
   * message received from AMF
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_pdu_session_modification_request(
      std::shared_ptr<oai::nas::Nas5gsmMessage>& nas_message,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle PDU Session Modification Complete
   * @param [std::shared_ptr<oai::nas::Nas5gsmMessage>&] nas_message: NAS
   * message received from AMF
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_pdu_session_modification_complete(
      std::shared_ptr<oai::nas::Nas5gsmMessage>& nas_message,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle PDU Session Modification Command Reject
   * @param [std::shared_ptr<oai::nas::Nas5gsmMessage>&] nas_message: NAS
   * message received from AMF
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_pdu_session_modification_command_reject(
      std::shared_ptr<oai::nas::Nas5gsmMessage>& nas_message,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle PDU Session Release Request
   * @param [std::shared_ptr<oai::nas::Nas5gsmMessage>&] nas_message: NAS
   * message received from AMF
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_pdu_session_release_request(
      std::shared_ptr<oai::nas::Nas5gsmMessage>& nas_message,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle PDU Session Release Complete
   * @param [std::shared_ptr<oai::nas::Nas5gsmMessage>&] nas_message: NAS
   * message received from AMF
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_pdu_session_release_complete(
      std::shared_ptr<oai::nas::Nas5gsmMessage>& nas_message,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle Service Request
   * @param [std::string&] n2_sm_information: NGAP message in form of string
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_service_request(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle AN Release procedure
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if SMF can handle successful, otherwise return false
   */
  bool handle_an_release(
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle PDU Session Resource Setup Response Transfer
   * @param [std::string&] n2_sm_information: NGAP message in form of string
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @return True if handle successful, otherwise return false
   */
  bool handle_pdu_session_resource_setup_response_transfer(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request);

  /*
   * Handle PDU Session Resource Setup Unsuccessful Transfer
   * @param [std::string&] n2_sm_information: NGAP message in form of string
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @return True if handle successful, otherwise return false
   */
  bool handle_pdu_session_resource_setup_unsuccessful_transfer(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request);

  /*
   * Handle PDU Session Resource Modify Response Transfer
   * @param [std::string&] n2_sm_information: NGAP message in form of string
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @return True if handle successful, otherwise return false
   */
  bool handle_pdu_session_resource_modify_response_transfer(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request);

  /*
   * Handle PDU Session Resource Release Response Transfer
   * @param [std::string&] n2_sm_information: NGAP message in form of string
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @return True if handle successful, otherwise return false
   */
  bool handle_pdu_session_resource_release_response_transfer(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle Xn Handover Patch Switch Request
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_ho_path_switch_req(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle N2 Handover Preparation (Phrase 1- Preparing)
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_ho_preparation_request(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle N2 Handover Preparation (Phrase 2- Prepared)
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_ho_preparation_request_ack(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle N2 Handover Preparation failure
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_ho_preparation_request_fail(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle N2 Handover Execution
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_ho_execution(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Handle N2 Handover Cancellation
   * @param [std::shared_ptr<itti_sbi_update_sm_context_request>&]
   * sm_context_request: Request message
   * @param [std::shared_ptr<itti_sbi_update_sm_context_response>&]
   * sm_context_resp: Response message
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @return True if handle successful, otherwise return false
   */
  bool handle_ho_cancellation(
      std::string& n2_sm_information,
      std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_request,
      std::shared_ptr<itti_sbi_update_sm_context_response>& sm_context_resp,
      std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Check the validity of the request according to user subscription and local
   * policies
   * @param [std::shared_ptr<itti_sbi_create_sm_context_request>] smreq
   * @return true if the request is valid, otherwise return false
   *
   */
  bool verify_sm_context_request(
      std::shared_ptr<itti_sbi_create_sm_context_request> smreq);

  /*
   * Insert a session management subscription into the SMF context
   * @param [const snssai_t&] snssai
   * @param [std::shared_ptr<session_management_subscription>&] ss: pointer to
   * the subscription
   * @return void
   */
  void insert_dnn_subscription(
      const snssai_t& snssai,
      std::shared_ptr<session_management_subscription>& ss);

  /*
   * Insert a session management subscription into the SMF context
   * @param [const snssai_t&] snssai
   * @param [const dnn&] dnn
   * @param [std::shared_ptr<session_management_subscription>&] ss: pointer to
   * the subscription
   * @return void
   */
  void insert_dnn_subscription(
      const snssai_t& snssai, const std::string& dnn,
      std::shared_ptr<session_management_subscription>& ss);

  /*
   * Verify whether a subscription data exist with a given dnn and snssai
   * @param [const std::string &] dnn: DNN
   * @param [const snssai_t&] snssai: single NSSAI
   *@return bool: Return true if a subscription data corresponding with dnn and
   *snssai exist, otherwise return false
   */
  bool is_dnn_snssai_subscription_data(
      const std::string& dnn, const snssai_t& snssai);

  /*
   * Find a session management subscription from a SMF context
   * @param [const snssai_t&] snssai
   * @param [std::shared_ptr<session_management_subscription>&] ss: pointer to
   * the subscription
   * @return void
   */
  bool find_dnn_subscription(
      const snssai_t& snssai,
      std::shared_ptr<session_management_subscription>& ss);

  /*
   * Get a unique key from SNSSAI
   * @param [const snssai_t&] snssai
   * @param [uint32_t&] key: generated key
   * @return void
   */
  void get_snssai_key(const snssai_t& snssai, uint32_t& key);

  /*
   * Convert all members of this class to string for logging
   * @return std::string
   */
  std::string toString() const;

  /*
   * Get the default QoS from the subscription
   * @param [const snssai_t&] snssai
   * @param [const std::string&] dnn
   * @param [subscribed_default_qos_t] default_qos
   * @return void
   */
  void get_default_qos(
      const snssai_t& snssai, const std::string& dnn,
      subscribed_default_qos_t& default_qos);

  /*
   * Set the value for Supi
   * @param [const std::string&] s
   * @return void
   */
  void set_supi(const std::string& s);

  /*
   * Get Supi member
   * @param
   * @return std::string
   */
  std::string get_supi() const;

  /*
   * Get the default QoS Rule for all QFIs
   * @param [oai::nas::QosRule] qos_rule
   * @param [const uint8_t] pdu_session_type: PDU session type (e.g., Ipv4,
   * Ipv6)
   * @return void
   */
  void get_default_qos_rule(
      oai::nas::QosRule& qos_rule, uint8_t pdu_session_type);

  /*
   * Get the default value of Session-AMBR
   * @param [SessionAmbr &] session_ambr
   * @param [const snssai_t &] snssai
   * @param [const std::string &] dnn
   * @return void
   */
  void get_session_ambr(
      oai::nas::SessionAmbr& session_ambr, const snssai_t& snssai,
      const std::string& dnn);

  /*
   * Get the default value of Session-AMBR
   * @param [session_ambr_t &] session_ambr
   * @param [const snssai_t &] snssai
   * @param [const std::string &] dnn
   * @return void
   */
  void get_session_ambr(
      session_ambr_t& session_ambr, const snssai_t& snssai,
      const std::string& dnn);

  /*
   * Get the default value of Session-AMBR and stored as
   * Ngap_PDUSessionAggregateMaximumBitRate
   * @param [Ngap_PDUSessionAggregateMaximumBitRate_t &] session_ambr
   * @param [const snssai_t &] snssai
   * @param [const std::string &] dnn
   * @return void
   */
  /* void get_session_ambr(
       Ngap_PDUSessionAggregateMaximumBitRate_t& session_ambr,
       const snssai_t& snssai, const std::string& dnn);
 */
  /*
   * Find the PDU Session with its ID
   * @param [const pdu_session_id_t &] psi: PDU Session ID
   * @param [std::shared_ptr<smf_pdu_session> &] sp: pointer to the PDU session
   * @return bool: return true if found, otherwise return false
   */
  bool find_pdu_session(
      const pdu_session_id_t& psi, std::shared_ptr<smf_pdu_session>& sp) const;

  bool find_pdu_session_from_seid(
      uint64_t seid, std::shared_ptr<smf_pdu_session>& sp);
  /*
   * Add a PDU Session to the PDU Session List
   * @param [const pdu_session_id_t &] psi: PDU Session ID
   * @param [const std::shared_ptr<smf_pdu_session> &] sp: pointer to the PDU
   * session
   * @return bool: return true if found, otherwise return false
   */
  bool add_pdu_session(
      const pdu_session_id_t& psi, const std::shared_ptr<smf_pdu_session>& sp);

  /*
   * Remove a PDU Session from the PDU Session List
   * @param [const pdu_session_id_t &] psi: PDU Session ID
   * @return bool: return true if success, otherwise return false
   */
  bool remove_pdu_session(const pdu_session_id_t& psi);

  /*
   * Get number of pdu sessions associated with this context
   * @param void
   * @return size_t: number of PDU sessions
   */
  size_t get_number_pdu_sessions() const;

  /*
   * Get all the PDU Sessions
   * @param [std::map<pdu_session_id_t, std::shared_ptr<smf_pdu_session>>&]
   * sessions: all PDU sessions
   * @return void
   */
  void get_pdu_sessions(
      std::map<pdu_session_id_t, std::shared_ptr<smf_pdu_session>>& sessions);

  /*
   * Get PDU related information
   * @param [const scid_t&] scid: SMF Context ID
   * @param [std::string&] supi: SUPI
   * @param [pdu_session_id_t&] pdu_session_id: PDU Session ID
   * @return true if this Context ID exist and can get related info, otherwise,
   * return false
   */
  bool get_pdu_session_info(
      const scid_t& scid, std::string& supi,
      pdu_session_id_t& pdu_session_id) const;

  /*
   * Get PDU related information
   * @param [const scid_t&] scid: SMF Context ID
   * @param [std::string&] supi: SUPI
   * @param [std::shared_ptr<smf_pdu_session>&] sp: Pointer to the PDU Session
   * Info
   * @return true if this Context ID exist and can get related info, otherwise,
   * return false
   */
  bool get_pdu_session_info(
      const scid_t& scid, std::string& supi,
      std::shared_ptr<smf_pdu_session>& sp) const;

  /*
   * Handle SM Context Status Change (Send notification AMF)
   * @param [scid_t] scid: SMF Context ID
   * @param [uint32_t] status: Updated status
   * @return void
   */
  void handle_sm_context_status_change(
      const scid_t& scid, const std::string& status) const;

  /*
   * Trigger PDU Session Release Notification (Send notification AMF)
   * @param [scid_t] scid: SMF Context ID
   * @param [uint8_t] http_version: HTTP version
   * @return void
   */
  void trigger_pdu_session_release(
      const scid_t& scid, const uint8_t& http_version) const;
  void handle_ee_pdu_session_release(
      const scid_t& scid, const uint8_t& http_version) const;

  void trigger_ue_ip_change(
      const scid_t& scid, const uint8_t& http_version) const;
  void handle_ue_ip_change(
      const scid_t& scid, const uint8_t& http_version) const;

  void trigger_plmn_change(
      const scid_t& scid, const uint8_t& http_version) const;
  void handle_plmn_change(
      const scid_t& scid, const uint8_t& http_version) const;

  void trigger_ddds(const scid_t& scid, const uint8_t& http_version) const;
  void handle_ddds(const scid_t& scid, const uint8_t& http_version) const;

  void trigger_pdusesest(const scid_t& scid, const uint8_t& http_version) const;
  void handle_pdusesest(const scid_t& scid, const uint8_t& http_version) const;

  void trigger_qos_monitoring(
      const seid_t& seid,
      const oai::_3gpp::model::SmfEventNotification& ev_notif_model,
      const uint8_t& http_version) const;
  void handle_qos_monitoring(
      const seid_t& seid,
      const oai::_3gpp::model::SmfEventNotification& ev_notif_model,
      const uint8_t& http_version) const;

  void trigger_flexcn_event(
      const scid_t& scid, const uint8_t& http_version) const;
  void handle_flexcn_event(
      const scid_t& scid, const uint8_t& http_version) const;

  /*
   * Update QoS information in the Response message according to the content of
   * decoded NAS msg
   * @param [std::shared_ptr<smf_pdu_session>&] sp: PDU session
   * @param [std::shared_ptr<pdu_session_update_sm_context_response>&] res:
   * Response message
   * @param [const std::shared_ptr<oai::nas::Nas5gsmMessage>&] nas_message: NAS
   * message
   * @return void
   */
  // TODO delete?

  void update_qos_info(
      std::shared_ptr<smf_pdu_session>& sp,
      oai::app::smf::pdu_session_update_sm_context_response& res,
      const std::shared_ptr<oai::nas::Nas5gsmMessage>& nas_message);

  /*
   * Get AMF Addr from the AMF Status URI (in string representation)
   * @param [const std::string&] status_uri: AMF's URI
   * @return string: AMF IP Addr
   */
  std::string get_amf_addr_from_amf_status_uri(const std::string& status_uri);

  /*
   * Set target AMF in case of HO
   * @param [const std::string&] amf: Target AMF
   * @return void
   */
  void set_target_amf(const std::string& amf);

  /*
   * Get target AMF in case of HO
   * @param [std::string&] amf: Target AMF
   * @return void
   */
  void get_target_amf(std::string& amf) const;

  /*
   * Get target AMF in case of HO
   * @param void
   * @return std::string
   */
  std::string get_target_amf() const;

  /*
   * Set PLMN
   * @param [const plmn_t&] plmn: PLMN
   * @return void
   */
  void set_plmn(const plmn_t& plmn);

  /*
   * get PLMN
   * @param [plmn_t&] plmn: store PLMN
   * @return void
   */
  void get_plmn(plmn_t& plmn) const;

  /*
   * Check if N2 HO for this PDU session can be accepted
   * @param [const ng_ran_target_id_t&] ran_target_id: Target ID
   * @param [const pdu_session_id_t&] pdu_session_id: PDU Session ID
   * @return true if the N2 HO can be accepted, otherwise return false
   *
   */
  bool check_handover_possibility(
      const ng_ran_target_id_t& ran_target_id,
      const pdu_session_id_t& pdu_session_id) const;

  /**
   * Send a PDU Session Establishment response with a reject
   * @param smreq Original request
   * @param cause NAS cause value for PDU session establishment reject
   * @param application_error PDU session establishment application error
   * @param http_status
   */
  void send_pdu_session_establishment_response_reject(
      const std::shared_ptr<itti_sbi_create_sm_context_request>& smreq,
      uint8_t cause, pdu_session_application_error_e application_error,
      uint16_t http_status);

  /**
   * Send a PDU session Create Response, based on the content of resp.
   * @param resp
   * @param sps: PDU Session
   */
  void send_pdu_session_create_response(
      const std::shared_ptr<itti_sbi_create_sm_context_response>& resp,
      const std::shared_ptr<smf_pdu_session>& sps);

  /**
   * Create a PDU session UPDATE response, based on the content of resp
   * @param resp
   * @pram session_procedure_type The session procedure type of this reply
   * @param validation_report Optional validation report for partial failures
   * (PCF-initiated)
   */
  void send_pdu_session_update_response(
      const std::shared_ptr<itti_sbi_update_sm_context_request>& req,
      const std::shared_ptr<itti_sbi_update_sm_context_response>& resp,
      const session_management_procedures_type_e& session_procedure_type,
      const std::shared_ptr<smf_pdu_session>& sps,
      const smf_policy_report& validation_report = {});

  /**
   * Create a PDU session Release response, based on the content of resp
   * @param resp
   */
  void send_pdu_session_release_response(
      const std::shared_ptr<itti_sbi_release_sm_context_request>& req,
      const std::shared_ptr<itti_sbi_release_sm_context_response>& resp,
      const session_management_procedures_type_e& session_procedure_type,
      const std::shared_ptr<smf_pdu_session>& sps);

  bool register_with_udm(
      const std::string& supi, const pdu_session_id_t& pdu_session_id,
      const oai::_3gpp::model::SmfRegistration& smf_registration);

  void deregister_with_udm(
      const std::string& supi, const pdu_session_id_t& pdu_session_id);

  bool add_sdm_subscription(
      const std::string& key,
      const std::shared_ptr<oai::_3gpp::model::SdmSubscription>&
          sdm_subscription);

  void get_sdm_subscription(
      const std::string& key,
      std::shared_ptr<oai::_3gpp::model::SdmSubscription>& sdm_subscription)
      const;

  void unsubscribe_sdm_subscriptions(
      const std::string& supi,
      const std::shared_ptr<oai::_3gpp::model::SdmSubscription>&
          sdm_subscription);

 private:
  std::vector<std::shared_ptr<smf_procedure>> pending_procedures;
  // snssai <-> session management subscription
  std::map<uint32_t, std::shared_ptr<session_management_subscription>>
      dnn_subscriptions;
  std::map<pdu_session_id_t, std::shared_ptr<smf_pdu_session>>
      pdu_sessions;  // Store all PDU Sessions associated with this UE
  mutable std::shared_mutex m_pdu_sessions_mutex;
  // key <-> SDM Subscription
  std::map<std::string, std::shared_ptr<oai::_3gpp::model::SdmSubscription>>
      sdm_subscriptions;
  mutable std::shared_mutex m_sdm_subscriptions;

  std::string supi;
  plmn_t plmn;

  std::string amf_id;
  std::string target_amf;  // targetServingNfId

  // Big recursive lock
  mutable std::recursive_mutex m_context;

  // for Event Handling
  oai::app::smf::smf_event event_sub;
  bs2::connection sm_context_status_connection;
  bs2::connection ee_pdu_session_release_connection;
  bs2::connection ee_ue_ip_change_connection;
  bs2::connection ee_plmn_change_connection;
  bs2::connection ee_ddds_connection;
  bs2::connection ee_pdusesest;
  bs2::connection ee_qos_monitoring_connection;
  bs2::connection ee_flexcn;
};
}  // namespace oai::app::smf

#endif
