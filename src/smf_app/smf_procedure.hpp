/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_SMF_PROCEDURE_HPP_SEEN
#define FILE_SMF_PROCEDURE_HPP_SEEN

#include <memory>
#include <mutex>
#include <set>

#include "3gpp_29.244.hpp"
#include "itti_msg_sbi.hpp"
#include "itti_msg_n4.hpp"
#include "itti_msg_n4_restore.hpp"
#include "itti_msg_nx.hpp"
#include "itti_msg_sbi.hpp"
#include "msg_pfcp.hpp"
#include "smf_msg.hpp"
#include "uint_generator.hpp"
#include "smf_pfcp_association.hpp"
#include "smf_qos_upf_edge.hpp"
#include "smf_policy_manager.hpp"

namespace oai::app::smf {

class smf_context;
class smf_pdu_session;

enum class smf_procedure_code : uint8_t { CONTINUE, ERROR, OK };

//------------------------------------------------------------------------------
class smf_procedure {
 private:
  static uint64_t generate_trxn_id() {
    return oai::utils::uint_uid_generator<uint64_t>::get_instance().get_uid();
  }

 public:
  static uint32_t generate_correlation_id() {
    return static_cast<uint32_t>(
        oai::utils::uint_uid_generator<uint64_t>::get_instance().get_uid());
  }
  uint64_t trxn_id;
  smf_procedure() { trxn_id = generate_trxn_id(); }
  explicit smf_procedure(uint64_t tx) { trxn_id = tx; }
  virtual ~smf_procedure() = default;
  virtual itti_msg_type_t get_procedure_type() { return ITTI_MSG_TYPE_NONE; }
  virtual smf_procedure_code handle_itti_msg(
      itti_n4_session_establishment_response& resp,
      std::shared_ptr<oai::app::smf::smf_context> pc) {
    return smf_procedure_code::OK;
  }
  virtual smf_procedure_code handle_itti_msg(
      itti_n4_session_modification_response& resp,
      std::shared_ptr<oai::app::smf::smf_context> pc) {
    return smf_procedure_code::OK;
  }
  virtual smf_procedure_code handle_itti_msg(
      itti_n4_session_deletion_response& resp,
      std::shared_ptr<oai::app::smf::smf_context> pc) {
    return smf_procedure_code::OK;
  }
};

class smf_pdu_session;

class smf_session_procedure : public smf_procedure {
 public:
  explicit smf_session_procedure(std::shared_ptr<smf_pdu_session>& ps)
      : smf_procedure(), sps(ps) {}

  std::shared_ptr<smf_pdu_session> sps;

  pfcp::create_qer pfcp_create_qer(const std::shared_ptr<qos_upf_edge>& edge);

  pfcp::create_far pfcp_create_far(const std::shared_ptr<qos_upf_edge>& edge);

  pfcp::create_pdr pfcp_create_pdr(const std::shared_ptr<qos_upf_edge>& edge);

  /**
   * @brief Builds the Packet Detection Information of an edge's PDR.
   *
   * Shared by pfcp_create_pdr() and pfcp_update_pdr(): an Update PDR replaces
   * the stored PDI wholesale (TS 29.244 §7.5.4.2), so both have to describe
   * the packet detection identically or the UPF loses the F-TEID / QFI it
   * matches tunnelled traffic on.
   *
   * @param edge the edge whose PDI is built
   * @param set_qfi whether the QFI is part of the detection information
   * @return the assembled PDI
   *
   * Standards: TS 29.244 §7.5.2.2 (PDI), §8.2.23 (Source Interface)
   */
  pfcp::pdi pfcp_build_pdi(
      const std::shared_ptr<qos_upf_edge>& edge, bool set_qfi);

  pfcp::create_urr pfcp_create_urr(const std::shared_ptr<qos_upf_edge>& edge);

  /**
   * @brief The session URR every PDR of this UPF links (TS 29.244 §5.2.2)
   * @return the URR ID, or 0 when usage reporting created none
   */
  pfcp::urr_id_t session_urr_id(
      const std::shared_ptr<qos_upf_edge>& edge) const;

  static pfcp::remove_pdr pfcp_remove_pdr(
      const std::shared_ptr<qos_upf_edge>& edge);

  static pfcp::remove_qer pfcp_remove_qer(
      const std::shared_ptr<qos_upf_edge>& edge);

  static pfcp::remove_far pfcp_remove_far(
      const std::shared_ptr<qos_upf_edge>& edge);

  pfcp::update_pdr pfcp_update_pdr(const std::shared_ptr<qos_upf_edge>& edge);

  static pfcp::update_qer pfcp_update_qer(
      const std::shared_ptr<qos_upf_edge>& edge);

  static pfcp::update_far pfcp_update_far(
      const std::shared_ptr<qos_upf_edge>& edge);

  static bool pfcp_outer_header_creation(
      const std::shared_ptr<qos_upf_edge>& edge,
      pfcp::outer_header_creation_t& outer_header);

 private:
  pfcp::ue_ip_address_t pfcp_ue_ip_address(
      const std::shared_ptr<qos_upf_edge>& edge);

  static pfcp::fteid_t pfcp_prepare_fteid(
      pfcp::fteid_t& fteid, const bool& ftup_supported,
      const oai::config::smf::upf& cfg);

  static bool pfcp_gbr(
      const std::shared_ptr<qos_upf_edge>& edge, pfcp::gbr_t& pfcp_gbr);

  static bool pfcp_mbr(
      const std::shared_ptr<qos_upf_edge>& edge, pfcp::mbr_t& pcp_mbr);

  static bool pfcp_sdf_filter(
      const std::shared_ptr<qos_upf_edge>& edge, pfcp::sdf_filter_t& sdf_filter,
      bool ethernet_sdf_filter = false);

  static bool pfcp_ethernet_packet_filter(
      const std::shared_ptr<qos_upf_edge>& edge,
      pfcp::ethernet_packet_filter& ethernet_packet_filter);

 protected:
  /**
   * Helper function to get current UPF from graph in a safe way
   * @param dl_edges
   * @param ul_edges
   * @param current_upf
   * @return ERROR in case not successful
   */
  smf_procedure_code get_current_upf(
      std::vector<std::shared_ptr<qos_upf_edge>>& dl_edges,
      std::vector<std::shared_ptr<qos_upf_edge>>& ul_edges,
      std::shared_ptr<pfcp_association>& current_upf);

  /**
   * Helper function to get next UPF from graph in a safe way
   * @param dl_edges
   * @param ul_edges
   * @param current_upf
   * @return ERROR in case not successful, OK when UPF graph is empty and
   * CONTINUE if UPF is not null
   */
  smf_procedure_code get_next_upf(
      std::vector<std::shared_ptr<qos_upf_edge>>& dl_edges,
      std::vector<std::shared_ptr<qos_upf_edge>>& ul_edges,
      std::shared_ptr<pfcp_association>& next_upf);

  static std::string to_string_fteid(const pfcp::fteid_t& fteid);

  static bool is_qfi_served_in_edges(
      const std::vector<pfcp::qfi_t>& qfis,
      const std::vector<std::shared_ptr<qos_upf_edge>>& edges,
      std::vector<std::shared_ptr<qos_upf_edge>>& served_edges);

  std::vector<pfcp::qfi_t> associate_fteid_with_created_pdrs(
      const std::vector<pfcp::created_pdr>& created_pdrs,
      const std::vector<std::shared_ptr<qos_upf_edge>>& edges);
  void check_if_all_qfis_are_handled(
      const std::vector<pfcp::qfi_t>& all_qfis_to_check,
      const std::vector<pfcp::qfi_t>& handled_qfis);
};

//------------------------------------------------------------------------------
class n4_session_restore_procedure : public smf_procedure {
 public:
  explicit n4_session_restore_procedure(
      std::set<pfcp::fseid_t>& sessions2restore)
      : smf_procedure(),
        pending_sessions(sessions2restore),
        restored_sessions() {
    sessions2restore.clear();
  }

  int run();
  //~n4_session_restore_procedure() {}
  std::set<pfcp::fseid_t> pending_sessions;
  std::set<pfcp::fseid_t> restored_sessions;
};

//------------------------------------------------------------------------------
class session_create_sm_context_procedure : public smf_session_procedure {
 public:
  explicit session_create_sm_context_procedure(
      std::shared_ptr<smf_pdu_session>& ps)
      : smf_session_procedure(ps),
        n4_triggered(),
        n11_triggered_pending(),
        n11_trigger() {}

  /*
   * Execute N11 Create SM Context Request procedure
   * @param [itti_sbi_create_sm_context_request] req
   * @param [itti_sbi_create_sm_context_response] resp
   * @param [std::shared_ptr<smf::smf_context>] sc: smf context
   * @return
   */
  smf_procedure_code run(
      const std::shared_ptr<itti_sbi_create_sm_context_request>& req,
      const std::shared_ptr<itti_sbi_create_sm_context_response>& resp,
      std::shared_ptr<oai::app::smf::smf_context> sc);

  /*
   * Handle N4 Session Establishment Response from UPF
   * @param [itti_n4_session_establishment_response] resp
   * @param [std::shared_ptr<smf::smf_context>] sc smf context
   * @return void
   */
  smf_procedure_code handle_itti_msg(
      itti_n4_session_establishment_response& resp,
      std::shared_ptr<oai::app::smf::smf_context> sc) override;

  std::shared_ptr<itti_n4_session_establishment_request> n4_triggered;

  std::shared_ptr<itti_sbi_create_sm_context_request> n11_trigger;
  std::shared_ptr<itti_sbi_create_sm_context_response> n11_triggered_pending;

  /**
   * Sends a session establishment request, based on current UPF graph
   * @return
   */
  smf_procedure_code send_n4_session_establishment_request();
};

//------------------------------------------------------------------------------
class session_update_sm_context_procedure : public smf_session_procedure {
 public:
  explicit session_update_sm_context_procedure(
      std::shared_ptr<smf_pdu_session>& ps)
      : smf_session_procedure(ps),
        n4_triggered(),
        n11_triggered_pending(),
        n11_trigger(),
        session_procedure_type() {}

  /*
   * Execute N11 Update SM Context Request procedure
   * @param [itti_sbi_update_sm_context_request] req
   * @param [itti_sbi_update_sm_context_response] resp
   * @param [std::shared_ptr<smf::smf_context>] sc: smf context
   * @return
   */
  smf_procedure_code run(
      const std::shared_ptr<itti_sbi_update_sm_context_request>& req,
      std::shared_ptr<itti_sbi_update_sm_context_response> resp,
      const std::shared_ptr<oai::app::smf::smf_context>& sc);

  /*
   * Handle N4 Session Modification Response from UPF
   * @param [itti_n4_session_modification_response] resp
   * @param [std::shared_ptr<smf::smf_context>] sc smf context
   * @return void
   */
  smf_procedure_code handle_itti_msg(
      itti_n4_session_modification_response& resp,
      std::shared_ptr<oai::app::smf::smf_context> sc) override;

  std::shared_ptr<itti_n4_session_modification_request> n4_triggered;

  std::shared_ptr<itti_sbi_update_sm_context_request> n11_trigger;
  std::shared_ptr<itti_sbi_update_sm_context_response> n11_triggered_pending;
  session_management_procedures_type_e session_procedure_type;

  policy_delta policy_delta_upf;
  smf_policy_report partial_success_report;
  // Pending policy decision - only committed after N4 success
  std::optional<SmPolicyDecision> pending_policy_decision;
  // Holds newly instantiated edge pairs before UPF confirmation
  std::vector<
      std::pair<std::shared_ptr<qos_upf_edge>, std::shared_ptr<qos_upf_edge>>>
      staged_new_edges;
  // Maps live edge -> the candidate change (QoS profile, SDF filter,
  // precedence) applied to it once the UPF accepts
  std::map<std::shared_ptr<qos_upf_edge>, qos_flow_change>
      staged_modified_edges;
  // Holds edges whose PDR/FAR/QER removal is in flight on N4. They stay in the
  // session graph until the UPF accepts, so a rejected removal leaves the
  // local forwarding state untouched.
  std::vector<std::shared_ptr<qos_upf_edge>> staged_removed_edges;

 private:
  /**
   * Sends a session modification request, based on the graph
   * Does only consider normal DL procedures
   * @return OK when successful, ERROR otherwise
   */
  smf_procedure_code send_n4_session_modification_request(
      const std::vector<pfcp::qfi_t>& list_of_qfis);

  void remove_pdrs_fars_qers(
      const std::vector<std::shared_ptr<qos_upf_edge>>& edges);

  smf_procedure_code send_n4_pcf_initiated_modification(
      const policy_delta& delta);

  /**
   * @brief Commits the staged flow removals to the local session state.
   *
   * Called once the UPF has accepted the N4 Session Modification: drops the
   * edges from the session graph, frees their QFIs and, with them, the
   * PCC-rule-to-QFI mapping. Until then the flows stay live locally.
   *
   * Standards: TS 23.501 §5.7.1.4 (QFI allocation), TS 29.244 §7.5.4
   */
  void commit_staged_flow_removals();

  /**
   * Gives up the user-plane activation of a session in a paging cycle, when
   * the UPF rejected the downlink N4 modification or its response could not
   * be used: back to DEACTIVATED, the only state a page can start from,
   * paging rule IDs released if this procedure emitted their Removes, paging
   * state reset, then a fresh paging rule installed. It rolls nothing else
   * back on the UPF: whatever the UPF applied stays. A no-op on an ordinary
   * service request and when paging is disabled.
   * @param [const std::shared_ptr<smf::smf_context>&] sc: smf context
   * @param [const char*] reason: what went wrong, for the log line
   * @return void
   */
  void abandon_paging_activation(
      const std::shared_ptr<oai::app::smf::smf_context>& sc,
      const char* reason);

  // Paging rule IDs allocated by this procedure; handed over to the session
  // handler only once the N4 response says the rule is live
  pfcp::pdr_id_t m_pending_paging_pdr_id{};
  pfcp::far_id_t m_pending_paging_far_id{};
  // set when this procedure emitted the Remove PDR/FAR of the armed paging
  // rule; also keeps a re-entry for the next UPF from removing them again
  bool m_paging_removes_emitted = false;
  // set when an AN release ended a page that had already consumed the paging
  // rule: the rule is replaced once the UPF accepts the release
  bool m_rearm_paging = false;
};

//------------------------------------------------------------------------------
class session_release_sm_context_procedure : public smf_session_procedure {
 public:
  explicit session_release_sm_context_procedure(
      std::shared_ptr<smf_pdu_session>& ps)
      : smf_session_procedure(ps),
        n4_triggered(),
        n11_triggered_pending(),
        n11_trigger(),
        session_procedure_type() {}

  /*
   * Execute N11 Release SM Context Request procedure
   * @param [itti_sbi_release_sm_context_request] req
   * @param [itti_sbi_release_sm_context_response] resp
   * @param [std::shared_ptr<smf::smf_context>] sc: smf context
   * @return
   */
  smf_procedure_code run(
      const std::shared_ptr<itti_sbi_release_sm_context_request>& req,
      std::shared_ptr<itti_sbi_release_sm_context_response> resp,
      const std::shared_ptr<oai::app::smf::smf_context>& sc);

  /*
   * Handle N4 Session Modification Response from UPF
   * @param [itti_n4_session_modification_response] resp
   * @param [std::shared_ptr<smf::smf_context>] sc smf context
   * @return void
   */
  smf_procedure_code handle_itti_msg(
      itti_n4_session_deletion_response& resp,
      std::shared_ptr<oai::app::smf::smf_context> sc) override;

  std::shared_ptr<itti_n4_session_deletion_request> n4_triggered;

  std::shared_ptr<itti_sbi_release_sm_context_request> n11_trigger;
  std::shared_ptr<itti_sbi_release_sm_context_response> n11_triggered_pending;
  session_management_procedures_type_e session_procedure_type;

 private:
  smf_procedure_code send_n4_session_deletion_request();
};

//------------------------------------------------------------------------------
/*
 * Network-triggered service request (paging): owns the uplink N4
 * modification, the N4 round trip that sets up the uplink on the UPF before
 * the UE is paged, so that the F-TEID of the N2 container the AMF buffers is
 * already live.
 */
class session_network_triggered_service_request_procedure
    : public smf_session_procedure {
 public:
  explicit session_network_triggered_service_request_procedure(
      std::shared_ptr<smf_pdu_session>& ps)
      : smf_session_procedure(ps), m_n4_triggered() {}

  /*
   * Execute the network-triggered service request procedure: prime the UPF
   * graph cursor and send the uplink N4 modification. The caller registers
   * this procedure with insert_procedure() before run().
   * @param [std::shared_ptr<smf::smf_context>] sc: smf context
   * @return CONTINUE when the modification is on the wire, ERROR otherwise
   */
  smf_procedure_code run(std::shared_ptr<oai::app::smf::smf_context> sc);

  /*
   * Handle the response to the uplink N4 modification
   * @param [itti_n4_session_modification_response] resp
   * @param [std::shared_ptr<smf::smf_context>] sc smf context
   * @return OK or ERROR, never CONTINUE: only those two make the dispatcher
   * unregister the procedure and decrement the N4 in-flight count
   */
  smf_procedure_code handle_itti_msg(
      itti_n4_session_modification_response& resp,
      std::shared_ptr<oai::app::smf::smf_context> sc) override;

 private:
  /**
   * Takes the UPF graph cursor once, caches the edges of the selected UPF and
   * the UPF configuration gates send_n4_uplink_modification() needs
   * @return OK when successful, ERROR otherwise
   */
  smf_procedure_code prime_graph_cursor();

  /**
   * Builds and sends the uplink N4 modification: the uplink FAR on every N6
   * edge and the uplink PDR on every N3 edge
   * @return CONTINUE when the message is on the wire, ERROR otherwise
   */
  smf_procedure_code send_n4_uplink_modification();

  /**
   * Clears the PFCP session state of every cached edge: the cleanup path when
   * the page could not be started
   */
  void clear_cached_edges();

  /**
   * The one failure branch of the response: returns upCnxState to
   * DEACTIVATED, clears the PFCP session state the modification assigned to
   * the cached edges, ends the page and replaces the paging rule, which has
   * already reported
   * @param [std::shared_ptr<smf::smf_context>] sc: smf context
   * @return ERROR, always
   */
  smf_procedure_code abandon_page(
      std::shared_ptr<oai::app::smf::smf_context> sc);

  // dl_edges hold the N3 edges and ul_edges the N6 edges: the vectors are
  // named after the FAR built on them, not after the PDR
  std::vector<std::shared_ptr<qos_upf_edge>> m_dl_edges;
  std::vector<std::shared_ptr<qos_upf_edge>> m_ul_edges;
  std::shared_ptr<pfcp_association> m_current_upf;
  // Copied out of the UPF configuration while the association is in hand:
  // oai::config::smf::upf is not default-constructible
  bool m_upf_enable_qers            = false;
  bool m_upf_enable_usage_reporting = false;
  std::shared_ptr<itti_n4_session_modification_request> m_n4_triggered;
};

//------------------------------------------------------------------------------
/*
 * Replaces the paging rule after a failed page: the old rule has already
 * reported, so one N4 modification removes it and creates a fresh one that
 * reports the next downlink packet. With no old rule stored, the fresh one is
 * only created.
 */
class session_paging_rearm_procedure : public smf_session_procedure {
 public:
  explicit session_paging_rearm_procedure(std::shared_ptr<smf_pdu_session>& ps)
      : smf_session_procedure(ps) {}

  /*
   * Send the N4 modification. The caller registers this procedure first.
   * @return CONTINUE when sent, ERROR otherwise
   */
  smf_procedure_code run();

  /*
   * Store the new paging rule IDs if the UPF accepted the modification
   * @return OK, always
   */
  smf_procedure_code handle_itti_msg(
      itti_n4_session_modification_response& resp,
      std::shared_ptr<oai::app::smf::smf_context> sc) override;

 private:
  pfcp::pdr_id_t m_old_pdr_id{};
  pfcp::far_id_t m_old_far_id{};
  pfcp::pdr_id_t m_new_pdr_id{};
  pfcp::far_id_t m_new_far_id{};
};

}  // namespace oai::app::smf
#include "../smf_app/smf_context.hpp"

#endif
