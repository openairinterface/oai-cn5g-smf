/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "smf_procedure.hpp"

#include <algorithm>  // std::search
#include <utility>

#include "3gpp_29.274.h"
#include "3gpp_29.500.h"
#include "3gpp_29.502.h"
#include "3gpp_29.512.h"
#include "3gpp_conversions.hpp"
#include "smf_3gpp_conversions.hpp"
#include "common_defs.h"
#include "conversions.hpp"
#include "itti.hpp"
#include "itti_msg_n4_restore.hpp"
#include "itti_msg_nx.hpp"
#include "logger.hpp"
#include "mime_parser.hpp"
#include "smf_app.hpp"
#include "smf_config.hpp"
#include "smf_context.hpp"
#include "smf_n2.hpp"
#include "smf_paging_rules.hpp"
#include "smf_pfcp_association.hpp"
#include "smf_sbi_helper.hpp"
#include "ProblemDetails.h"
#include "3gpp_24.501.hpp"
#include "Arp.h"
#include "PreemptionCapability_anyOf.h"
#include "PreemptionVulnerability_anyOf.h"

using namespace pfcp;
using namespace oai::app::smf;
using namespace oai::_3gpp::model;
using namespace oai::_3gpp::model;
using namespace oai::utils::sdf_conversions;

extern itti_mw* itti_inst;
extern oai::app::smf::smf_app* smf_app_inst;
extern std::unique_ptr<oai::config::smf::smf_config> smf_cfg;

//------------------------------------------------------------------------------
std::string smf_session_procedure::to_string_fteid(const pfcp::fteid_t& fteid) {
  return fmt::format(
      "F-TEID ID 0x{:X} - IP: {}", fteid.teid,
      oai::utils::conv::toString(fteid.ipv4_address));
}

//------------------------------------------------------------------------------
pfcp::ue_ip_address_t smf_session_procedure::pfcp_ue_ip_address(
    const std::shared_ptr<qos_upf_edge>& edge) {
  // only used in PDR,so when it is a downlink edge, we are in UL procedure
  pfcp::ue_ip_address_t ue_ip;
  if (edge->uplink) {
    ue_ip.sd = 1;
  } else {
    ue_ip.sd = 0;
  }
  if (sps->ipv4) {
    ue_ip.v4           = 1;
    ue_ip.ipv4_address = sps->ipv4_address;
  }
  // TODO malformed PFCP message, should be fixed in PFCP layer, but we dont
  // need it for now
  if (sps->ipv6) {
    ue_ip.v6 = 0;
    // ue_ip.ipv6_address = sps->ipv6_address;
  }
  return ue_ip;
}

//------------------------------------------------------------------------------
pfcp::fteid_t smf_session_procedure::pfcp_prepare_fteid(
    pfcp::fteid_t& fteid, const bool& ftup_supported,
    const oai::config::smf::upf& cfg) {
  pfcp::fteid_t local_fteid;
  if (!ftup_supported) {
    Logger::smf_app().info(
        "Generating N3-UL TEID since current UPF does not support TEID "
        "Creation");
    local_fteid.ch   = 0;
    local_fteid.v4   = 1;
    local_fteid.chid = 0;
    if (cfg.get_local_n3_ip().empty()) {
      Logger::smf_app().warn(
          "The UPF %s does not support F-TEID creation, but you did not "
          "configure the N3 host IP. We will try with the UPF hostname",
          cfg.get_host());
      local_fteid.ipv4_address = cfg.get_node_id().u1.ipv4_address;
    } else {
      local_fteid.ipv4_address =
          oai::utils::conv::fromString(cfg.get_local_n3_ip());
    }
    // TODO upon session release, we have to free this F-TEID again
    local_fteid.teid = smf_app_inst->generate_teid();
    fteid            = local_fteid;
    Logger::smf_app().info(
        "    UL F-TEID 0x%" PRIx32 " allocated for N3 IPv4 Addr : %s",
        local_fteid.teid,
        oai::utils::conv::toString(local_fteid.ipv4_address).c_str());
  } else if (fteid.is_zero()) {
    local_fteid.ch   = 1;
    local_fteid.v4   = 1;
    local_fteid.chid = 1;
    // same choose ID, indicates that same TEID should be generated for
    // more than one PDR
    local_fteid.choose_id = 42;
  } else {
    local_fteid = fteid;
  }
  return local_fteid;
}

//------------------------------------------------------------------------------
bool smf_session_procedure::pfcp_gbr(
    const std::shared_ptr<qos_upf_edge>& edge, pfcp::gbr_t& gbr_pfcp) {
  gbr_pfcp = {};
  std::string bitrate;
  if (edge->uplink) {
    if (!edge->qos_profile.gbrUlIsSet()) return false;
    bitrate = edge->qos_profile.getGbrUl();
  } else {
    if (!edge->qos_profile.gbrDlIsSet()) return false;
    bitrate = edge->qos_profile.getGbrDl();
  }

  uint32_t gbr;
  if (!parse_bitrate_string_to_unit(bitrate, bitrate_unit_e::KBPS, gbr)) {
    Logger::smf_app().error(
        "Cannot parse GBR bitrate for PFCP, use default 10000 Kbit/s");
    gbr = 10000;
  }
  if (edge->uplink) {
    gbr_pfcp.ul_gbr = gbr;
  } else {
    gbr_pfcp.dl_gbr = gbr;
  }
  return true;
}

//------------------------------------------------------------------------------
bool smf_session_procedure::pfcp_mbr(
    const std::shared_ptr<qos_upf_edge>& edge, pfcp::mbr_t& mbr_pfcp) {
  mbr_pfcp = {};
  std::string bitrate;
  if (edge->uplink) {
    if (edge->qos_profile.maxbrUlIsSet()) {
      bitrate = edge->qos_profile.getMaxbrUl();
    } else if (!edge->session_ambr_ul.empty()) {
      // No per-flow MFBR: bound the flow by the session AMBR instead, so a
      // non-GBR flow still arrives at the UPF with a rate to enforce.
      bitrate = edge->session_ambr_ul;
    } else {
      return false;
    }
  } else {
    if (edge->qos_profile.maxbrDlIsSet()) {
      bitrate = edge->qos_profile.getMaxbrDl();
    } else if (!edge->session_ambr_dl.empty()) {
      bitrate = edge->session_ambr_dl;
    } else {
      return false;
    }
  }

  uint32_t mbr;
  if (!parse_bitrate_string_to_unit(bitrate, bitrate_unit_e::KBPS, mbr)) {
    Logger::smf_app().error(
        "Cannot parse MBR bitrate for PFCP, use default 20000 Kbit/s");
    mbr = 20000;
  }
  if (edge->uplink) {
    mbr_pfcp.ul_mbr = mbr;
  } else {
    mbr_pfcp.dl_mbr = mbr;
  }
  return true;
}

//------------------------------------------------------------------------------
pfcp::create_qer smf_session_procedure::pfcp_create_qer(
    const std::shared_ptr<qos_upf_edge>& edge) {
  oai::config::smf::upf cfg   = edge->source_upf->get_upf_config();
  pfcp::create_qer create_qer = {};
  pfcp::gate_status_t gate_status;
  pfcp::mbr_t maximum_bitrate;
  pfcp::gbr_t guaranteed_bitrate;

  // Check if the qer_id in edge is 0, if so, generate a new qer_id using the
  // session handler and assign it to edge->qer_id. Set the new QER ID in the
  // create_qer object.
  if (edge->qer_id.qer_id == 0) {
    edge->qer_id = sps->get_session_handler()->generate_qer_id();
  }
  create_qer.set(edge->qer_id);

  if (edge->uplink) {
    gate_status.ul_gate = OPEN;
  } else {
    gate_status.dl_gate = OPEN;
  }

  create_qer.set(gate_status);

  if (pfcp_mbr(edge, maximum_bitrate)) {
    create_qer.set(maximum_bitrate);
  }
  if (pfcp_gbr(edge, guaranteed_bitrate)) {
    create_qer.set(guaranteed_bitrate);
  }
  create_qer.set(edge->qfi);

  return create_qer;
}

//------------------------------------------------------------------------------
pfcp::create_far smf_session_procedure::pfcp_create_far(
    const std::shared_ptr<qos_upf_edge>& edge) {
  // When we have a FAR and edge is uplink we know we are in an uplink procedure
  //  e.g. FAR from N3 to N6, N6 is uplink edge -> uplink procedure

  oai::config::smf::upf cfg         = edge->source_upf->get_upf_config();
  pfcp::create_far create_far       = {};
  pfcp::apply_action_t apply_action = {};
  pfcp::forwarding_parameters forwarding_parameters   = {};
  pfcp::outer_header_creation_t outer_header_creation = {};

  // forwarding_parameters IEs
  pfcp::destination_interface_t destination_interface = {};

  apply_action.forw = 1;  // forward the packets

  if (edge->far_id.far_id == 0) {
    edge->far_id = sps->get_session_handler()->generate_far_id();
  }

  // ACCESS is for downlink, CORE for uplink
  if (edge->uplink) {
    destination_interface.interface_value = pfcp::INTERFACE_VALUE_CORE;
  } else {
    destination_interface.interface_value = pfcp::INTERFACE_VALUE_ACCESS;

    if (cfg.enable_dl_pdr_in_session_establishment()) {
      apply_action.forw = 0;
      apply_action.drop = 1;
      create_far.set(edge->far_id);
      create_far.set(apply_action);
      return create_far;
    }
  }

  forwarding_parameters.set(destination_interface);

  //-------------------
  // Network Instance
  //-------------------
  if (!edge->nw_instance.empty()) {
    pfcp::network_instance_t network_instance = {};
    network_instance.network_instance         = edge->nw_instance;
    forwarding_parameters.set(network_instance);
  }
  // we only support URL type redirect information for now
  if (edge->uplink && edge->redirect_information.isRedirectEnabled() &&
      edge->redirect_information.getRedirectAddressType().getEnumValue() ==
          oai::_3gpp::model::RedirectAddressType_anyOf::
              eRedirectAddressType_anyOf::URL) {
    forwarding_parameters.set(edge->get_pfcp_redirect_information());
  }
  UPInterfaceType n6_type;
  n6_type.setEnumValue(UPInterfaceType_anyOf::eUPInterfaceType_anyOf::N6);

  if (pfcp_outer_header_creation(edge, outer_header_creation)) {
    forwarding_parameters.set(outer_header_creation);
  }

  create_far.set(edge->far_id);
  create_far.set(apply_action);
  create_far.set(
      forwarding_parameters);  // should check since destination
                               // interface is directly set to FAR (as
                               // described in Table 5.8.2.11.6-1)
  return create_far;
}

//------------------------------------------------------------------------------
pfcp::pdi smf_session_procedure::pfcp_build_pdi(
    const std::shared_ptr<qos_upf_edge>& edge, bool set_qfi) {
  // Packet detection information (see Table 7.5.2.2-2: PDI IE within PFCP
  // Session Establishment Request, 3GPP TS 29.244 V16.0.0)
  oai::config::smf::upf cfg = edge->source_upf->get_upf_config();
  pfcp::up_function_features_s up_features =
      edge->source_upf->function_features.second;

  pfcp::pdi pdi                                       = {};
  pfcp::source_interface_t source_interface           = {};
  pfcp::fteid_t local_fteid                           = {};
  pfcp::sdf_filter_t sdf_filter                       = {};
  pfcp::_3gpp_interface_type_t source_interface_type  = {};
  pfcp::ethernet_packet_filter ethernet_packet_filter = {};

  if (edge->uplink) {
    source_interface.interface_value = pfcp::INTERFACE_VALUE_CORE;
  } else {
    source_interface.interface_value = pfcp::INTERFACE_VALUE_ACCESS;
  }
  pdi.set(source_interface);

  //-------------------
  // Network Instance for Forward Action
  //-------------------
  if (!edge->nw_instance.empty()) {
    pfcp::network_instance_t network_instance = {};
    network_instance.network_instance         = edge->nw_instance;
    pdi.set(network_instance);
  }

  UPInterfaceType n6_type;
  n6_type.setEnumValue(UPInterfaceType_anyOf::eUPInterfaceType_anyOf::N6);

  UPInterfaceType n3_type;
  n3_type.setEnumValue(UPInterfaceType_anyOf::eUPInterfaceType_anyOf::N3);

  UPInterfaceType n9_type;
  n9_type.setEnumValue(UPInterfaceType_anyOf::eUPInterfaceType_anyOf::N9);

  if (edge->type != n6_type) {
    local_fteid = pfcp_prepare_fteid(edge->fteid, up_features.ftup, cfg);
    // in UPLINK always choose ID
    if (edge->uplink) {
      local_fteid.chid = 0;
    }
    pdi.set(local_fteid);
  }

  // UE IP address
  if (sps->pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_IPV4 ||
      sps->pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_IPV6 ||
      sps->pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_IPV4V6) {
    pdi.set(pfcp_ue_ip_address(edge));
  }

  bool have_interface_type = false;
  if (edge->type == n3_type) {
    // TS 29.244 Table 8.2.118-1: 11 = N3 3GPP Access. 14 (N3 for data
    // forwarding) is for indirect forwarding tunnels only.
    source_interface_type.interface_type_value =
        pfcp::_3GPP_INTERFACE_TYPE_N3_3GPP_ACCESS;
    have_interface_type = true;
  } else if (edge->type == n9_type) {
    source_interface_type.interface_type_value = pfcp::_3GPP_INTERFACE_TYPE_N9;
    have_interface_type                        = true;
  }

  if (set_qfi) {
    pdi.set(edge->qfi);  // QFI - QoS Flow ID
  }

  // Framed IPv4 Route
  if (!sps->ipv4_frame_route.empty()) {
    if (up_features.frrt) {
      for (const auto& framed_route : sps->ipv4_frame_route) {
        pdi.set(framed_route);
        Logger::smf_app().debug(
            "Framed Route %s is set", framed_route.framed_route);
      }
    } else {
      Logger::smf_app().warn(
          "Received framed routing information from UDM but UPF does not "
          "support framed routing.");
    }
  }
  // TODO: Traffic Endpoint ID
  // TODO: Application ID
  // TODO: Framed Route Information
  // TODO: Framed-Routing
  // TODO: Framed-IPv6-Route

  if (sps->pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_ETHERNET) {
    // Ethernet PDU Session Information
    if (edge->uplink) {  // For DL PDR
      pfcp::ethernet_pdu_session_information_t
          ethernet_pdu_session_information  = {};
      ethernet_pdu_session_information.ethi = 1;
      pdi.set(ethernet_pdu_session_information);
    }

    // Ethernet Packet Filter
    if (pfcp_ethernet_packet_filter(edge, ethernet_packet_filter)) {
      pdi.set(ethernet_packet_filter);
    }
  }

  if (pfcp_sdf_filter(edge, sdf_filter)) {
    pdi.set(sdf_filter);
  }

  if (have_interface_type) {
    pdi.set(source_interface_type);
  }

  return pdi;
}

//------------------------------------------------------------------------------
// The session has a single URR (pfcp_create_urr on the first access edge), and
// TS 29.244 §5.2.2 measures only the traffic of the PDRs that reference it: a
// PDR without the URR ID, uplink or downlink, is not counted. So every PDR on
// this UPF links that URR, and none sends URR ID 0 (not a valid rule ID).
pfcp::urr_id_t smf_session_procedure::session_urr_id(
    const std::shared_ptr<qos_upf_edge>& edge) const {
  if (edge->urr_id.urr_id != 0) return edge->urr_id;
  if (edge->associated_edge && edge->associated_edge->urr_id.urr_id != 0)
    return edge->associated_edge->urr_id;
  std::shared_ptr<upf_graph> graph =
      sps->get_session_handler()->get_session_graph();
  if (graph) {
    for (const auto& e : graph->get_access_edges()) {
      if (e->source_upf == edge->source_upf && e->urr_id.urr_id != 0)
        return e->urr_id;
    }
  }
  return pfcp::urr_id_t{};
}

//------------------------------------------------------------------------------
pfcp::create_pdr smf_session_procedure::pfcp_create_pdr(
    const std::shared_ptr<qos_upf_edge>& edge) {
  // When we have a PDR and edge is uplink we know we are in a downlink
  // procedure, e.g. PDR from N6 to N3 -> N6 is uplink edge, so downlink
  // procedure

  oai::config::smf::upf cfg = edge->source_upf->get_upf_config();
  //-------------------
  // IE create_pdr (section 5.8.2.11.3@TS 23.501)
  //-------------------
  pfcp::create_pdr create_pdr                       = {};
  pfcp::precedence_t precedence                     = {};
  pfcp::outer_header_removal_t outer_header_removal = {};

  if (edge->pdr_id.rule_id == 0) {
    edge->pdr_id = sps->get_session_handler()->generate_pdr_id();
  }
  create_pdr.set(edge->pdr_id);
  Logger::smf_app().debug("Created PDR ID, rule ID %d", edge->pdr_id.rule_id);

  UPInterfaceType n6_type;
  n6_type.setEnumValue(UPInterfaceType_anyOf::eUPInterfaceType_anyOf::N6);

  // do not remove outer header in dl direction
  // also we dont add this information if we use DL PDR in session establishment
  // as we update it later anyway
  const bool tunnelled =
      edge->type != n6_type && !cfg.enable_dl_pdr_in_session_establishment();

  pfcp::pdi pdi = pfcp_build_pdi(edge, tunnelled);

  if (tunnelled) {
    outer_header_removal.outer_header_removal_description =
        OUTER_HEADER_REMOVAL_GTPU_UDP_IPV4;
    create_pdr.set(outer_header_removal);
  }

  // Here we take the precedence directly from the PCC rules. It should be okay
  // because both values are integer, but we might need to provide another
  // mapping
  precedence.precedence = edge->precedence;

  create_pdr.set(precedence);
  create_pdr.set(pdi);

  // we take the FAR ID of the associated edge, so either from the same QFI or
  // from the same path for UL CL
  create_pdr.set(edge->associated_edge->far_id);

  // Assign the QER ID from the associated edge to the PDR object. Establish a
  // relationship between the PDR and a specific QER that dictates how QoS
  // policies should be enforced for traffic handled by this PDR.
  if (cfg.enable_qers()) {
    create_pdr.set(edge->associated_edge->qer_id);
  }

  if (cfg.enable_usage_reporting()) {
    const pfcp::urr_id_t urr_id = session_urr_id(edge);
    if (urr_id.urr_id != 0) create_pdr.set(urr_id);
  }

  return create_pdr;
}

//------------------------------------------------------------------------------
pfcp::create_urr smf_session_procedure::pfcp_create_urr(
    const std::shared_ptr<qos_upf_edge>& edge) {
  if (edge->urr_id.urr_id == 0) {
    edge->urr_id = sps->get_session_handler()->generate_urr_id();
  }
  pfcp::create_urr create_urr                   = {};
  pfcp::measurement_method_t measurement_method = {};
  pfcp::measurement_period_t measurement_Period = {};
  pfcp::reporting_triggers_t reporting_triggers = {};
  pfcp::volume_threshold_t volume_threshold     = {};
  pfcp::time_threshold_t time_threshold         = {};

  // Hardcoded values for the moment
  measurement_method.volum              = 1;  // Volume based usage report
  measurement_method.durat              = 1;
  measurement_Period.measurement_period = 10;  // Every 10 Sec
  reporting_triggers.perio              = 1;   // Periodic usage report
  reporting_triggers.volth              = 1;
  reporting_triggers.timth              = 1;
  reporting_triggers.volqu              = 0;
  reporting_triggers.timqu              = 0;

  volume_threshold.dlvol           = 1;
  volume_threshold.ulvol           = 0;
  volume_threshold.tovol           = 0;
  volume_threshold.downlink_volume = 1000;

  time_threshold.time_threshold = 5;

  create_urr.set(edge->urr_id);
  create_urr.set(measurement_method);
  create_urr.set(measurement_Period);
  create_urr.set(reporting_triggers);
  create_urr.set(time_threshold);
  create_urr.set(volume_threshold);

  return create_urr;
}

//------------------------------------------------------------------------------
pfcp::remove_pdr smf_session_procedure::pfcp_remove_pdr(
    const std::shared_ptr<qos_upf_edge>& edge) {
  pfcp::remove_pdr remove_pdr;
  remove_pdr.set(edge->pdr_id);
  return remove_pdr;
}

//------------------------------------------------------------------------------
pfcp::remove_qer smf_session_procedure::pfcp_remove_qer(
    const std::shared_ptr<qos_upf_edge>& edge) {
  pfcp::remove_qer remove_qer;
  remove_qer.set(edge->qer_id);

  return remove_qer;
}

//------------------------------------------------------------------------------
pfcp::remove_far smf_session_procedure::pfcp_remove_far(
    const std::shared_ptr<qos_upf_edge>& edge) {
  pfcp::remove_far remove_far;
  remove_far.set(edge->far_id);

  return remove_far;
}

//------------------------------------------------------------------------------
pfcp::update_pdr smf_session_procedure::pfcp_update_pdr(
    const std::shared_ptr<qos_upf_edge>& edge) {
  // An Update PDR replaces the stored PDI (TS 29.244 §7.5.4.2), so it is built
  // from the same helper as the Create PDR: a partial PDI would drop the
  // F-TEID and QFI the UPF matches tunnelled traffic on.
  oai::config::smf::upf cfg = edge->source_upf->get_upf_config();

  pfcp::update_pdr update_pdr                       = {};
  pfcp::precedence_t precedence                     = {};
  pfcp::outer_header_removal_t outer_header_removal = {};

  UPInterfaceType n6_type;
  n6_type.setEnumValue(UPInterfaceType_anyOf::eUPInterfaceType_anyOf::N6);

  // Unlike the Create PDR there is no DL-PDR-in-establishment exception here:
  // by now the tunnel exists, so the QFI and the header removal always apply.
  const bool tunnelled = edge->type != n6_type;

  pfcp::pdi pdi = pfcp_build_pdi(edge, tunnelled);

  if (tunnelled) {
    outer_header_removal.outer_header_removal_description =
        OUTER_HEADER_REMOVAL_GTPU_UDP_IPV4;
    update_pdr.set(outer_header_removal);
  }

  if (cfg.enable_usage_reporting()) {
    const pfcp::urr_id_t urr_id = session_urr_id(edge);
    if (urr_id.urr_id != 0) update_pdr.set(urr_id);
  }

  precedence.precedence = edge->precedence;

  update_pdr.set(edge->pdr_id);
  update_pdr.set(precedence);
  update_pdr.set(pdi);
  update_pdr.set(edge->associated_edge->far_id);

  return update_pdr;
}

//------------------------------------------------------------------------------
pfcp::update_qer smf_session_procedure::pfcp_update_qer(
    const std::shared_ptr<qos_upf_edge>& edge) {
  // Retrieve the existing QER associated with the edge for updating
  pfcp::update_qer update_qer = {};

  // Retrieve the existing QER ID from the edge
  pfcp::qer_id_t qer_id = edge->qer_id;

  // Update QER attributes based on edge properties
  pfcp::gate_status_t gate_status;
  pfcp::mbr_t maximum_bitrate;
  pfcp::gbr_t guaranteed_bitrate;
  // TODO: Update Packet Rate
  // TODO: Update Reflective QoS

  if (edge->uplink) {
    gate_status.ul_gate = OPEN;
  } else {
    gate_status.dl_gate = OPEN;
  }

  update_qer.set(qer_id);
  update_qer.set(gate_status);
  if (pfcp_mbr(edge, maximum_bitrate)) {
    update_qer.set(maximum_bitrate);
  }
  if (pfcp_gbr(edge, guaranteed_bitrate)) {
    update_qer.set(guaranteed_bitrate);
  }

  update_qer.set(edge->qfi);

  return update_qer;
}

//------------------------------------------------------------------------------
pfcp::update_far smf_session_procedure::pfcp_update_far(
    const std::shared_ptr<qos_upf_edge>& edge) {
  // TODO there is some duplicated code from create_far
  // Update FAR
  pfcp::update_far update_far                                     = {};
  pfcp::apply_action_t apply_action                               = {};
  pfcp::update_forwarding_parameters update_forwarding_parameters = {};
  pfcp::destination_interface_t destination_interface             = {};
  pfcp::outer_header_creation_t outer_header_creation             = {};

  if (edge->uplink) {
    destination_interface.interface_value = pfcp::INTERFACE_VALUE_CORE;
  } else {
    destination_interface.interface_value = pfcp::INTERFACE_VALUE_ACCESS;
  }
  update_forwarding_parameters.set(destination_interface);
  if (pfcp_outer_header_creation(edge, outer_header_creation)) {
    update_forwarding_parameters.set(outer_header_creation);
  }

  update_far.set(update_forwarding_parameters);
  apply_action.forw = 1;  // forward the packets

  update_far.set(edge->far_id);
  update_far.set(apply_action);

  return update_far;
}

//------------------------------------------------------------------------------
bool smf_session_procedure::pfcp_outer_header_creation(
    const std::shared_ptr<qos_upf_edge>& edge,
    outer_header_creation_t& outer_header) {
  UPInterfaceType n6_type;
  n6_type.setEnumValue(UPInterfaceType_anyOf::eUPInterfaceType_anyOf::N6);

  if (edge->type != n6_type) {
    outer_header.outer_header_creation_description =
        OUTER_HEADER_CREATION_GTPU_UDP_IPV4;
    outer_header.teid         = edge->next_hop_fteid.teid;
    outer_header.ipv4_address = edge->next_hop_fteid.ipv4_address;
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
smf_procedure_code smf_session_procedure::get_current_upf(
    std::vector<std::shared_ptr<qos_upf_edge>>& dl_edges,
    std::vector<std::shared_ptr<qos_upf_edge>>& ul_edges,
    std::shared_ptr<pfcp_association>& current_upf) {
  std::shared_ptr<upf_graph> graph =
      sps->get_session_handler()->get_session_graph();
  if (!graph) {
    Logger::smf_app().warn("UPF graph does not exist. Abort PFCP procedure");
    return smf_procedure_code::ERROR;
  }

  graph->dfs_current_upf(dl_edges, ul_edges, current_upf);

  if (!current_upf || ul_edges.empty() || dl_edges.empty()) {
    Logger::smf_app().warn("UPF selection failed!");
    return smf_procedure_code::ERROR;
  }
  return smf_procedure_code::OK;
}

//------------------------------------------------------------------------------
smf_procedure_code smf_session_procedure::get_next_upf(
    std::vector<std::shared_ptr<qos_upf_edge>>& dl_edges,
    std::vector<std::shared_ptr<qos_upf_edge>>& ul_edges,
    std::shared_ptr<pfcp_association>& next_upf) {
  std::shared_ptr<upf_graph> graph =
      sps->get_session_handler()->get_session_graph();
  if (!graph) {
    Logger::smf_app().warn("UPF graph does not exist. Abort PFCP procedure");
    return smf_procedure_code::ERROR;
  }

  // at some point the graph has to return true, otherwise we are done
  while (!graph->dfs_next_upf(dl_edges, ul_edges, next_upf));

  if (!next_upf) {
    Logger::smf_app().debug("UPF graph in SMF finished");
    return smf_procedure_code::OK;
  }

  if (dl_edges.empty() || ul_edges.empty()) {
    Logger::smf_app().warn("UPF selection failed!");
    return smf_procedure_code::ERROR;
  }

  return smf_procedure_code::CONTINUE;
}

//------------------------------------------------------------------------------
bool smf_session_procedure::is_qfi_served_in_edges(
    const std::vector<pfcp::qfi_t>& qfis,
    const std::vector<std::shared_ptr<qos_upf_edge>>& edges,
    std::vector<std::shared_ptr<qos_upf_edge>>& served_edges) {
  served_edges.clear();
  if (qfis.empty()) {
    Logger::smf_app().debug(
        "QFIs are not served in edges, because list of QFIs is empty (maybe "
        "because of an earlier reject");
    return false;
  }
  bool found_qfi = false;
  for (const auto& qfi : qfis) {
    Logger::smf_app().debug("Checking if QFI %d is served in edges", qfi.qfi);
    for (const auto& edge : edges) {
      if (qfi == edge->qfi) {
        found_qfi = true;
        served_edges.push_back(edge);
      }
    }
  }

  if (!found_qfi) {
    Logger::smf_app().error(
        "Requested QFIs does not exist in PDU session. Cannot modify PFCP "
        "session");
    return false;
  }
  return true;
}

//------------------------------------------------------------------------------
std::vector<pfcp::qfi_t>
smf_session_procedure::associate_fteid_with_created_pdrs(
    const std::vector<pfcp::created_pdr>& created_pdrs,
    const std::vector<std::shared_ptr<qos_upf_edge>>& edges) {
  // using set to eliminate duplicates (e.g. for UL CL scenario)
  std::set<uint8_t> used_qfis;
  std::vector<pfcp::qfi_t> used_qfis_pfcp;
  for (const auto& it : created_pdrs) {
    pfcp::pdr_id_t pdr_id = {};
    if (it.get(pdr_id)) {
      for (const auto& edge : edges) {
        if (edge->pdr_id == pdr_id && it.get(edge->fteid)) {
          Logger::smf_app().debug(
              "Successfully associate PDR %u with %s (QFI: %d)",
              edge->pdr_id.rule_id, to_string_fteid(edge->fteid),
              edge->qfi.qfi);
          used_qfis.insert(edge->qfi.qfi);
          sps->get_session_handler()
              ->get_session_graph()
              ->update_next_hop_fteid(edge, edge->fteid);
        }
      }
    } else {
      Logger::smf_app().error("Could not get pdr_id for created_pdr");
    }
  }

  for (const auto& qfi : used_qfis) {
    pfcp::qfi_t pfcp_qfi;
    pfcp_qfi.qfi = qfi;
    used_qfis_pfcp.push_back(pfcp_qfi);
  }

  return used_qfis_pfcp;
}

//------------------------------------------------------------------------------
void smf_session_procedure::check_if_all_qfis_are_handled(
    const std::vector<pfcp::qfi_t>& all_qfis_to_check,
    const std::vector<pfcp::qfi_t>& handled_qfis) {
  if (all_qfis_to_check.size() != handled_qfis.size()) {
    Logger::smf_app().error(
        "Not all QFIs were handled by UPF, rejecting PDU session");
    sps->get_session_handler()->set_cause(k5gsmCauseRequestRejectedUnspecified);
  }

  // set the values to be updated in session handler
  sps->get_session_handler()->set_qfis_to_be_updated(handled_qfis);
}

//------------------------------------------------------------------------------
bool smf_session_procedure::pfcp_sdf_filter(
    const std::shared_ptr<qos_upf_edge>& edge, sdf_filter_t& sdf_filter,
    bool ethernet_sdf_filter) {
  bool is_uplink_fdir, is_downlink_fdir;
  if (ethernet_sdf_filter) {
    if (!edge->flow_information.getEthFlowDescription().fDescIsSet()) {
      return false;
    }
    is_uplink_fdir =
        session_handler::is_uplink_eth_flow_direction(edge->flow_information);
    is_downlink_fdir =
        session_handler::is_downlink_eth_flow_direction(edge->flow_information);
  } else {
    is_uplink_fdir =
        session_handler::is_uplink_flow_direction(edge->flow_information);
    is_downlink_fdir =
        session_handler::is_downlink_flow_direction(edge->flow_information);
  }

  // UL and DL edge is reversed, as it is from UPF point of view
  bool add_sdf_filter = false;
  if (is_uplink_fdir && !edge->uplink) {
    add_sdf_filter = true;
  }
  if (is_downlink_fdir && edge->uplink) {
    add_sdf_filter = true;
  }

  // A PDI without an SDF filter matches every packet on its source interface.
  // When the flow information describes only the opposite direction, leaving
  // this PDR unfiltered gives the PCC rule's QER the whole of the UE's traffic
  // in this direction -- and because AF-derived rules carry a lower (stronger)
  // precedence than the default rule, it wins for every packet. The SDF
  // template describes the service data flow as a whole; TS 29.244 clause
  // 8.2.5 has the UPF evaluate it against the PDR's own direction, so the same
  // description is the correct filter for both edges. The direction the rule
  // actually limits is carried by the QER's per-direction MBR/GBR, not by
  // omitting the filter.
  if (!add_sdf_filter) {
    add_sdf_filter =
        ethernet_sdf_filter ?
            edge->flow_information.getEthFlowDescription().fDescIsSet() :
            (edge->flow_information.flowDescriptionIsSet() &&
             !edge->flow_information.getFlowDescription().empty());
  }

  if (add_sdf_filter) {
    sdf_filter.fd = 1;
    if (ethernet_sdf_filter) {
      sdf_filter.flow_description =
          edge->flow_information.getEthFlowDescription().getFDesc();
    } else {
      sdf_filter.flow_description = edge->flow_information.getFlowDescription();
    }

    sdf_filter.length_of_flow_description =
        sdf_filter.flow_description.length();
    return true;
  }

  return false;
}

//------------------------------------------------------------------------------
bool smf_session_procedure::pfcp_ethernet_packet_filter(
    const std::shared_ptr<qos_upf_edge>& edge,
    ethernet_packet_filter& ethernet_packet_filter) {
  if (!edge->flow_information.ethFlowDescriptionIsSet()) {
    Logger::smf_app().warn("No Ethernet Flow Description found!");
    return false;
  }
  auto ethFlowDescription = edge->flow_information.getEthFlowDescription();

  // UL and DL edge is reversed, as it is from UPF point of view
  bool add_eth_filter = false;
  if (session_handler::is_uplink_eth_flow_direction(edge->flow_information) &&
      !edge->uplink) {
    add_eth_filter = true;
  }
  if (session_handler::is_downlink_eth_flow_direction(edge->flow_information) &&
      edge->uplink) {
    add_eth_filter = true;
  }
  if (add_eth_filter) {
    // TODO: IF BIDIRECTIONAL set Properties && ID (Only ID without Properties &
    // Filter definition for second direction)

    // Mac Address
    mac_address_t mac_address = {};
    bool set_mac_address      = false;
    // Add source address as single address or range
    if (ethFlowDescription.sourceMacAddrIsSet()) {
      mac_address.sour = 1;
      oai::utils::conv::string_to_uint_mac_address(
          ethFlowDescription.getSourceMacAddr(), mac_address.source_mac_address,
          '-');
      if (ethFlowDescription.srcMacAddrEndIsSet()) {
        mac_address.usou = 1;
        oai::utils::conv::string_to_uint_mac_address(
            ethFlowDescription.getSrcMacAddrEnd(),
            mac_address.upper_source_mac_address, '-');
      }
      set_mac_address = true;
    } else if (ethFlowDescription.srcMacAddrEndIsSet()) {
      Logger::smf_app().error(
          "Source MAC end address (srcMacAddrEnd) is set without a starting "
          "MAC address "
          "(sourceMacAddr). MacAddress IE is excluded from Ethernet Packet "
          "Filter due to invalid config.");
    }

    // Add dest address as single address or range
    if (ethFlowDescription.destMacAddrIsSet()) {
      mac_address.dest = 1;
      oai::utils::conv::string_to_uint_mac_address(
          ethFlowDescription.getDestMacAddr(),
          mac_address.destination_mac_address, '-');
      if (ethFlowDescription.destMacAddrEndIsSet()) {
        mac_address.udes = 1;
        oai::utils::conv::string_to_uint_mac_address(
            ethFlowDescription.getDestMacAddrEnd(),
            mac_address.upper_destination_mac_address, '-');
      }
      set_mac_address = true;
    } else if (ethFlowDescription.destMacAddrEndIsSet()) {
      Logger::smf_app().error(
          "Destination MAC end address (destMacAddrEnd) is set without a "
          "starting MAC "
          "address (destMacAddr). MacAddress IE is excluded from Ethernet "
          "Packet Filter due to invalid config.");
    }

    if (set_mac_address) {
      ethernet_packet_filter.set(mac_address);
    }

    // EtherType
    ethertype_t ethertype = {};
    oai::utils::xgpp_conv::ethType_to_pcfp_ethertype(
        ethFlowDescription.getEthType(), ethertype);
    ethernet_packet_filter.set(ethertype);

    // C-TAG and V-TAG
    if (ethFlowDescription.vlanTagsIsSet()) {
      Logger::smf_app().warn(
          "VLAN-TAG is configured for the Ethernet Packet Filter but is not "
          "yet supported");
      // TODO: parse VLAN Tags to C-TAGs and V-TAGs
    }

    // SDF Filter
    pfcp::sdf_filter_t sdf_filter = {};
    if (pfcp_sdf_filter(edge, sdf_filter, true)) {
      ethernet_packet_filter.set(sdf_filter);
    }

    return true;
  }

  return false;
}

//------------------------------------------------------------------------------
int n4_session_restore_procedure::run() {
  if (pending_sessions.size()) {
    itti_n4_restore* itti_msg = nullptr;
    for (std::set<pfcp::fseid_t>::iterator it = pending_sessions.begin();
         it != pending_sessions.end(); ++it) {
      if (!itti_msg) {
        itti_msg = new itti_n4_restore(TASK_SMF_N4, TASK_SMF_APP);
      }
      itti_msg->sessions.insert(*it);
      if (itti_msg->sessions.size() >= 64) {
        std::shared_ptr<itti_n4_restore> i =
            std::shared_ptr<itti_n4_restore>(itti_msg);
        int ret = itti_inst->send_msg(i);
        if (RETURNok != ret) {
          Logger::smf_n4().error(
              "Could not send ITTI message %s to task TASK_SMF_APP",
              i->get_msg_name());
        }
        itti_msg = nullptr;
      }
    }
    if (itti_msg) {
      std::shared_ptr<itti_n4_restore> i =
          std::shared_ptr<itti_n4_restore>(itti_msg);
      int ret = itti_inst->send_msg(i);
      if (RETURNok != ret) {
        Logger::smf_n4().error(
            "Could not send ITTI message %s to task TASK_SMF_APP",
            i->get_msg_name());
        return RETURNerror;
      }
    }
  }
  return RETURNok;
}

//------------------------------------------------------------------------------
smf_procedure_code
session_create_sm_context_procedure::send_n4_session_establishment_request() {
  std::shared_ptr<pfcp_association> current_upf;
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges;
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges;
  smf_procedure_code res = get_current_upf(dl_edges, ul_edges, current_upf);
  if (res != smf_procedure_code::OK) {
    return res;
  }

  n4_triggered = std::make_shared<itti_n4_session_establishment_request>(
      TASK_SMF_APP, TASK_SMF_N4);
  n4_triggered->trxn_id = this->trxn_id;
  n4_triggered->r_endpoint =
      endpoint(current_upf->node_id.u1.ipv4_address, pfcp::default_port);

  //-------------------
  // IE node_id_t
  //-------------------
  pfcp::node_id_t node_id = {};
  smf_cfg->get_pfcp_node_id(node_id);
  n4_triggered->pfcp_ies.set(node_id);

  //-------------------
  // IE fseid_t
  //-------------------
  pfcp::fseid_t cp_fseid = {};
  smf_cfg->get_pfcp_fseid(cp_fseid);
  cp_fseid.seid      = sps->seid;
  n4_triggered->seid = sps->seid;
  n4_triggered->pfcp_ies.set(cp_fseid);

  oai::config::smf::upf upf_cfg = current_upf->get_upf_config();

  //-------------------
  // IE PDN Type
  //-------------------
  if (sps->pdu_session_type.pdu_session_type == PDU_SESSION_TYPE_E_ETHERNET) {
    pfcp::pdn_type_t pdn_type = {};
    oai::utils::xgpp_conv::pdu_session_type_to_pdn_type(
        sps->pdu_session_type.pdu_session_type, pdn_type);
    n4_triggered->pfcp_ies.set(pdn_type);
  }

  //-------------------
  // IE CREATE_URR ( Usage Reporting Rules)
  //-------------------
  if (current_upf->get_upf_config().enable_usage_reporting()) {
    pfcp::create_urr create_urr = pfcp_create_urr(dl_edges[0]);
    n4_triggered->pfcp_ies.set(create_urr);
  }

  //-------------------
  // IE CREATE_FAR, CREATE_QER and CREATE_PDR
  //-------------------
  for (const auto& ul_edge : ul_edges) {
    n4_triggered->pfcp_ies.set(pfcp_create_far(ul_edge));
    if (upf_cfg.enable_qers()) {
      n4_triggered->pfcp_ies.set(pfcp_create_qer(ul_edge));
    }
  }
  for (const auto& dl_edge : dl_edges) {
    nlohmann::json j = dl_edge->flow_information;
    Logger::smf_app().info("Create PDR for FlowInfo:\n %s", j.dump());
    n4_triggered->pfcp_ies.set(pfcp_create_pdr(dl_edge));
  }

  if (upf_cfg.enable_dl_pdr_in_session_establishment()) {
    for (const auto& dl_edge : dl_edges) {
      n4_triggered->pfcp_ies.set(pfcp_create_far(dl_edge));
      if (upf_cfg.enable_qers()) {
        n4_triggered->pfcp_ies.set(pfcp_create_qer(dl_edge));
      }
    }
    for (const auto& ul_edge : ul_edges) {
      n4_triggered->pfcp_ies.set(pfcp_create_far(ul_edge));
      if (upf_cfg.enable_qers()) {
        n4_triggered->pfcp_ies.set(pfcp_create_qer(ul_edge));
      }
    }

    Logger::smf_app().info(
        "Adding DL PDR and FAR during PFCP session establishment");
  }

  // TODO: verify whether N4 SessionID should be included in PDR and FAR
  // (Section 5.8.2.11@3GPP TS 23.501)

  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_N4",
      n4_triggered->get_msg_name());
  int ret = itti_inst->send_msg(n4_triggered);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_N4",
        n4_triggered->get_msg_name());
    return smf_procedure_code::ERROR;
  }
  return smf_procedure_code::CONTINUE;
}

//------------------------------------------------------------------------------
smf_procedure_code session_create_sm_context_procedure::run(
    const std::shared_ptr<itti_sbi_create_sm_context_request>& sm_context_req,
    const std::shared_ptr<itti_sbi_create_sm_context_response>& sm_context_resp,
    std::shared_ptr<smf::smf_context> sc) {
  Logger::smf_app().info("Perform a procedure - Create SM Context Request");
  // TODO check if compatible with ongoing procedures if any
  std::shared_ptr<upf_graph> graph = {};

  upf_selection_criteria criteria;
  // The criteria carry a match-all filter, so they describe the default flow
  // until a PCC rule overrides them. On PFCP the lower value wins
  // (TS 29.244 §8.2.11), so leaving the zero-initialised 0 here would let the
  // default PDR shadow every dedicated one.
  criteria.precedence = kDefaultFlowPfcpPrecedence;
  criteria.dnn        = sm_context_req->req.get_dnn();
  xgpp_conv::snssai_to_model(sm_context_req->req.get_snssai(), criteria.snssai);

  // get the default QoS profile
  // TODO differentiate between No-PCF default QoS and PCF authorized Qos
  // scenario
  subscribed_default_qos_t default_qos                = {};
  std::shared_ptr<session_management_subscription> ss = {};
  sc->get_default_qos(
      sm_context_req->req.get_snssai(), sm_context_req->req.get_dnn(),
      default_qos);

  criteria.qos_profile.setR5qi(default_qos._5qi);

  // TODO this conversion should be somewhere else but is only used once so far
  oai::_3gpp::model::Arp arp;
  oai::_3gpp::model::PreemptionVulnerability preempt_vuln;
  from_json(default_qos.arp.preempt_vuln, preempt_vuln);
  oai::_3gpp::model::PreemptionCapability preempt_cap;
  from_json(default_qos.arp.preempt_cap, preempt_cap);

  arp.setPreemptCap(preempt_cap);
  arp.setPreemptVuln(preempt_vuln);
  arp.setPriorityLevel(default_qos.arp.priority_level);

  criteria.qos_profile.setArp(arp);
  if (default_qos.priority_level != 0) {
    criteria.qos_profile.setPriorityLevel(default_qos.priority_level);
  }

  // Carry the session AMBR to the QER. It reaches the gNB over N2 but never
  // reached the UPF over N4, so a non-GBR flow -- 5QI 9, the default, which
  // carries no MFBR -- arrived with no rate to enforce. It travels beside the
  // QoS profile rather than inside it: that profile is the per-flow
  // authorisation the UE and gNB are told about, and an aggregate limit put
  // there would be signalled as a per-QFI maximum and applied once per flow.
  {
    session_ambr_t ambr = {};
    sc->get_session_ambr(
        ambr, sm_context_req->req.get_snssai(), sm_context_req->req.get_dnn());
    criteria.session_ambr_ul = ambr.uplink;
    criteria.session_ambr_dl = ambr.downlink;
    Logger::smf_app().debug(
        "Session AMBR for the QER: ul=%s dl=%s",
        ambr.uplink.empty() ? "unset" : ambr.uplink.c_str(),
        ambr.downlink.empty() ? "unset" : ambr.downlink.c_str());
  }

  // Find PDU session
  std::shared_ptr<smf_context_ref> scf = {};
  if (smf_app_inst->is_scid_2_smf_context(sm_context_req->scid)) {
    scf = smf_app_inst->scid_2_smf_context(sm_context_req->scid);
    // scf.get()->upf_node_id = up_node_id;
    std::shared_ptr<smf_pdu_session> sp = {};
    if (!sc->find_pdu_session(scf->pdu_session_id, sp)) {
      Logger::smf_app().warn("PDU session context does not exist!");
      sm_context_resp->res.set_cause(
          PDU_SESSION_APPLICATION_ERROR_CONTEXT_NOT_FOUND);
      return smf_procedure_code::ERROR;
    }

    if (sp->policy_ptr) {
      graph = pfcp_associations::get_instance().select_up_node(
          sp->policy_ptr->decision, criteria);
      if (!graph) {
        Logger::smf_app().warn(
            "UPF selection based on PCC rules failed. Use any UPF.");
      }
    }
    if (!graph) {
      // No policies found or graph selection failed, use default UPF selection
      graph = pfcp_associations::get_instance().select_up_node(criteria);
    }
    // if still there is no graph, send an error
    if (!graph) {
      // TODO better error code?
      sm_context_resp->res.set_cause(
          PDU_SESSION_APPLICATION_ERROR_PEER_NOT_RESPONDING);
      return smf_procedure_code::ERROR;
    } else {
      sp->get_session_handler()->set_session_graph(graph);
    }
  } else {
    Logger::smf_app().warn(
        "SM Context associated with this id " SCID_FMT " does not exit!",
        sm_context_req->scid);
    // TODO:
  }

  //-------------------
  n11_trigger           = sm_context_req;
  n11_triggered_pending = sm_context_resp;
  uint64_t seid         = smf_app_inst->generate_seid();
  sps->set_seid(seid);
  // for finding procedure when receiving response
  smf_app_inst->set_seid_2_smf_context(seid, sc);

  graph->start_asynch_dfs_procedure(true);

  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges;
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges;
  std::shared_ptr<pfcp_association> upf = {};
  // Get next UPF for the first N4 session establishment
  smf_procedure_code res = get_next_upf(dl_edges, ul_edges, upf);
  if (res != smf_procedure_code::CONTINUE) {
    return res;
  }

  return send_n4_session_establishment_request();
}

//------------------------------------------------------------------------------
smf_procedure_code session_create_sm_context_procedure::handle_itti_msg(
    itti_n4_session_establishment_response& resp,
    std::shared_ptr<smf::smf_context> sc) {
  Logger::smf_app().debug(
      "Handle N4 Session Establishment Response (PDU Session Id %d)",
      n11_trigger->req.get_pdu_session_id());

  pfcp::cause_t cause = {};
  resp.pfcp_ies.get(cause);
  if (cause.cause_value == pfcp::CAUSE_VALUE_REQUEST_ACCEPTED) {
    resp.pfcp_ies.get(sps->up_fseid);
    n11_triggered_pending->res.set_cause(k5gsmCauseRequestAccepted);
  } else {
    // remove QFIs to be handled to
    sps->get_session_handler()->set_qfis_to_be_updated({});
    Logger::smf_app().warn(
        "N4 Session Establishment Request for PDU Session ID %d was rejected "
        "by UPF",
        n11_trigger->req.get_pdu_session_id());
    // TODO we should have a good cause mapping here
    n11_triggered_pending->res.set_cause(k5gsmCauseRequestRejectedUnspecified);
    // TODO we need to abort all ongoing sessions
    return smf_procedure_code::ERROR;
  }

  std::shared_ptr<pfcp_association> current_upf = {};
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges;
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges;

  if (get_current_upf(dl_edges, ul_edges, current_upf) !=
      smf_procedure_code::OK) {
    return smf_procedure_code::ERROR;
  }
  oai::config::smf::upf upf_cfg = current_upf->get_upf_config();

  pfcp::up_function_features_s up_features =
      current_upf->function_features.second;

  // TODO
  /*
  if (upf_cfg.enable_dl_pdr_in_session_establishment() &&
      resp.pfcp_ies.created_pdrs.empty()) {
    pfcp::pdr_id_t pdr_id_tmp;
    // we use qos flow for 1st PDR for the moment
    // TODO: remove this hardcoding of qos flow
    pdr_id_tmp.rule_id = 1;
    auto flow          = dl_edges[0].get_qos_flow(pdr_id_tmp);
    if (flow) {
      default_qos_flow = flow;
    }
  } */
  std::vector<pfcp::qfi_t> used_qfis =
      associate_fteid_with_created_pdrs(resp.pfcp_ies.created_pdrs, dl_edges);

  UPInterfaceType n9_type;
  n9_type.setEnumValue(UPInterfaceType_anyOf::eUPInterfaceType_anyOf::N9);
  // covers the case that UL CL is returned from algorithm, but not all TEIDs
  // have been set (not all paths explored yet)
  //  we go through until no UPF is left or until we find one to send N4 to
  bool search_upf = true;
  bool send_n4    = true;
  smf_procedure_code send_n4_res;
  while (search_upf) {
    std::vector<std::shared_ptr<qos_upf_edge>> next_dl_edges;
    std::vector<std::shared_ptr<qos_upf_edge>> next_ul_edges;
    std::shared_ptr<pfcp_association> next_upf = {};
    send_n4_res = get_next_upf(next_dl_edges, next_ul_edges, next_upf);
    if (send_n4_res != smf_procedure_code::CONTINUE) {
      search_upf = false;
      send_n4    = false;
    } else {
      Logger::smf_app().debug(
          "Try to send N4 to UPF %s", next_upf->get_printable_name());
      // update FTEID for forward tunnel info for this edge
      send_n4 = true;
      for (const auto& ul_edge : next_ul_edges) {
        if (ul_edge->type == n9_type && ul_edge->next_hop_fteid.is_zero()) {
          Logger::smf_app().debug(
              "UPF %s has unvisited UL edges", next_upf->get_printable_name());
          send_n4 = false;
        }
      }
      // if we found UPF to send N4, we don't need to search UPF anymore
      search_upf = !send_n4;
    }
  }
  if (send_n4) {
    return send_n4_session_establishment_request();
  }

  auto all_qfis = sps->get_session_handler()->get_all_qfis();

  if (up_features.ftup) {
    check_if_all_qfis_are_handled(all_qfis, used_qfis);
  } else {
    // If UPF does not support TEID Creation then set all qfis to be updated in
    // session handler
    sps->get_session_handler()->set_qfis_to_be_updated(all_qfis);
  }

  for (const auto& flow :
       sps->get_session_handler()->get_qos_flows_context_updated()) {
    n11_triggered_pending->res.add_qos_flow_context(flow);
  }

  return smf_procedure_code::OK;
}

//------------------------------------------------------------------------------
smf_procedure_code
session_update_sm_context_procedure::send_n4_session_modification_request(
    const std::vector<pfcp::qfi_t>& list_of_qfis) {
  Logger::smf_app().debug("Send N4 Session Modification Request");

  std::shared_ptr<pfcp_association> current_upf = {};
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges{};
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges{};
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges_to_use{};
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges_to_use{};

  if (get_current_upf(dl_edges, ul_edges, current_upf) !=
      smf_procedure_code::OK) {
    return smf_procedure_code::ERROR;
  }

  if (list_of_qfis.empty()) {
    dl_edges_to_use = dl_edges;
    ul_edges_to_use = ul_edges;
  } else {
    // get edges for QFIs to be updated
    is_qfi_served_in_edges(list_of_qfis, dl_edges, dl_edges_to_use);
    is_qfi_served_in_edges(list_of_qfis, ul_edges, ul_edges_to_use);
  }

  oai::config::smf::upf upf_cfg = current_upf->get_upf_config();

  n4_triggered = std::make_shared<itti_n4_session_modification_request>(
      TASK_SMF_APP, TASK_SMF_N4);
  n4_triggered->seid    = sps->up_fseid.seid;
  n4_triggered->trxn_id = this->trxn_id;
  n4_triggered->r_endpoint =
      endpoint(current_upf->node_id.u1.ipv4_address, pfcp::default_port);

  // The armed paging rule has to leave the UPF in the same message that
  // re-creates the real downlink rules: it holds the lower precedence and
  // would keep winning the CORE lookup, silently buffering every downlink
  // packet. Only stored ids are removed, and only once: a Remove for a rule
  // the UPF does not hold answers Cause 73 and aborts the whole message,
  // Creates included. A re-entry here targets another UPF's session.
  const bool remove_paging_rule =
      !m_paging_removes_emitted and smf_cfg->smf()->get_paging().enable() and
      sps->is_paging_armed() and
      (session_procedure_type == session_management_procedures_type_e::
                                     SERVICE_REQUEST_UE_TRIGGERED_STEP2);
  if (remove_paging_rule) {
    pfcp::pdr_id_t paging_pdr_id = {};
    pfcp::far_id_t paging_far_id = {};
    sps->get_session_handler()->get_paging_rule_ids(
        paging_pdr_id, paging_far_id);
    if (paging_pdr_id.rule_id != 0) {
      pfcp::remove_pdr remove_pdr = {};
      remove_pdr.set(paging_pdr_id);
      n4_triggered->pfcp_ies.set(remove_pdr);
    }
    if (paging_far_id.far_id != 0) {
      pfcp::remove_far remove_far = {};
      remove_far.set(paging_far_id);
      n4_triggered->pfcp_ies.set(remove_far);
    }
    if (paging_pdr_id.rule_id != 0 or paging_far_id.far_id != 0) {
      m_paging_removes_emitted = true;
      Logger::smf_app().info(
          "Paging: removing the armed paging rule of SEID " SEID_FMT
          " (PDR %u / FAR %u)",
          sps->seid, paging_pdr_id.rule_id, paging_far_id.far_id);
    }
  }

  for (const auto& dl_edge : dl_edges_to_use) {
    n4_triggered->pfcp_ies.set(pfcp_create_far(dl_edge));
    if (upf_cfg.enable_qers()) {
      n4_triggered->pfcp_ies.set(pfcp_create_qer(dl_edge));
    }
  }

  for (const auto& ul_edge : ul_edges_to_use) {
    n4_triggered->pfcp_ies.set(pfcp_create_pdr(ul_edge));
  }

  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_N4",
      n4_triggered->get_msg_name());
  int ret = itti_inst->send_msg(n4_triggered);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_N4",
        n4_triggered->get_msg_name());
    return smf_procedure_code::ERROR;
  }
  return smf_procedure_code::CONTINUE;
}

//------------------------------------------------------------------------------
smf_procedure_code
session_update_sm_context_procedure::send_n4_pcf_initiated_modification(
    const policy_delta& delta) {
  // Standards:
  //   - TS 29.244 §7.5.4 (PFCP Session Modification), §5.2.1A (PDR),
  //     §5.2.3 (FAR), §5.2.5 (QER); TS 23.502 §4.3.3.2 (PDU Session
  //     Modification)

  std::shared_ptr<pfcp_association> current_upf = {};
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges{};
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges{};

  if (get_current_upf(dl_edges, ul_edges, current_upf) !=
      smf_procedure_code::OK) {
    return smf_procedure_code::ERROR;
  }

  config::smf::upf upf_cfg = current_upf->get_upf_config();
  std::shared_ptr<upf_graph> graph =
      sps->get_session_handler()->get_session_graph();

  n4_triggered = std::make_shared<itti_n4_session_modification_request>(
      TASK_SMF_APP, TASK_SMF_N4);
  n4_triggered->seid    = sps->up_fseid.seid;
  n4_triggered->trxn_id = this->trxn_id;
  n4_triggered->r_endpoint =
      endpoint(current_upf->node_id.u1.ipv4_address, default_port);

  // all edges (both directions) for convenience
  std::vector<std::shared_ptr<qos_upf_edge>> all_edges = dl_edges;
  all_edges.insert(all_edges.end(), ul_edges.begin(), ul_edges.end());

  // --- Modify phase: update the flow in place (no teardown) ---------------
  // The QER carries the bitrates, the PDR the SDF filter and the precedence,
  // so a changed PCC rule needs both (TS 29.244 §7.5.4.3, §8.2.11).
  std::vector<qfi_t> qfis_to_update = {};
  staged_modified_edges.clear();
  for (const auto& change : delta.to_modify) {
    for (const auto& edge : all_edges) {
      if (edge->qfi.qfi != change.qfi) continue;

      // STAGE: save the whole change, applied to the edge on N4 success
      staged_modified_edges[edge] = change;

      qfi_t q = {};
      q.qfi   = change.qfi;
      qfis_to_update.push_back(q);

      // Build the IEs from a copy carrying the new values: the live edge is
      // only updated once the UPF accepted them.
      auto candidate_edge              = std::make_shared<qos_upf_edge>(*edge);
      candidate_edge->qos_profile      = change.qos_profile;
      candidate_edge->flow_information = change.flow_information;
      candidate_edge->precedence       = change.precedence;

      if (edge->qer_id.qer_id != 0) {
        n4_triggered->pfcp_ies.set(pfcp_update_qer(candidate_edge));
      }
      if (edge->pdr_id.rule_id != 0) {
        n4_triggered->pfcp_ies.set(pfcp_update_pdr(candidate_edge));
      }
    }
  }

  // --- Remove phase: release one flow -------------------------------------
  for (const auto& change : delta.to_remove) {
    sps->get_session_handler()->mark_qfi_for_release(change.qfi);
  }

  std::set<uint8_t> remove_set = {};
  for (const auto& qfi : delta.to_remove) remove_set.insert(qfi.qfi);

  // STAGE: the edges stay in the graph until the UPF accepts the removal,
  // see commit_staged_flow_removals().
  staged_removed_edges.clear();
  for (const auto& edge : all_edges) {
    if (remove_set.count(edge->qfi.qfi) == 0) continue;
    staged_removed_edges.push_back(edge);
    if (edge->pdr_id.rule_id != 0)
      n4_triggered->pfcp_ies.set(pfcp_remove_pdr(edge));
    if (edge->far_id.far_id != 0)
      n4_triggered->pfcp_ies.set(pfcp_remove_far(edge));
    if (edge->qer_id.qer_id != 0)
      n4_triggered->pfcp_ies.set(pfcp_remove_qer(edge));
  }

  // --- Add phase: install a genuinely new flow ----------------------------
  // TODO: replace cloning with real Phase 2/3 flow creation (QFI allocation,
  //   generated PDR/FAR/QER from the policy, DL TEID from the N2 response).

  staged_new_edges.clear();
  for (const auto& change : delta.to_add) {
    if (dl_edges.empty() || !dl_edges[0]->associated_edge) {
      Logger::smf_app().error(
          "No DL/UL edge pair available to clone the new QoS flow");
      continue;
    }

    if (change.qfi == 0) {
      Logger::smf_app().error(
          "QFI pool exhausted, cannot add flow for rule '%s'",
          change.pcc_rule_id.c_str());
      continue;
    }

    qfi_t q = {};
    q.qfi   = change.qfi;
    qfis_to_update.push_back(q);
    n11_trigger->req.add_qfi(change.qfi);

    std::shared_ptr<qos_upf_edge> new_dl =
        std::make_shared<qos_upf_edge>(*dl_edges[0]);
    std::shared_ptr<qos_upf_edge> new_ul =
        std::make_shared<qos_upf_edge>(*dl_edges[0]->associated_edge);
    new_dl->associated_edge = new_ul;
    new_ul->associated_edge = new_dl;

    for (const auto& edge : {new_dl, new_ul}) {
      edge->qfi.qfi          = change.qfi;
      edge->qos_profile      = change.qos_profile;
      edge->flow_information = change.flow_information;
      edge->precedence       = change.precedence;
      edge->default_qos      = false;
      edge->pdr_id           = pdr_id_t{};
      edge->far_id           = far_id_t{};
      edge->qer_id           = qer_id_t{};
      edge->urr_id           = urr_id_t{};
      edge->qos_rule_id      = 0;
    }
    staged_new_edges.push_back({new_dl, new_ul});

    // Create the full flow (same order as establishment / the modification
    // path): UL side FAR+QER -> DL PDR, then DL side FAR+QER -> UL PDR.
    n4_triggered->pfcp_ies.set(pfcp_create_far(new_ul));
    if (upf_cfg.enable_qers())
      n4_triggered->pfcp_ies.set(pfcp_create_qer(new_ul));
    n4_triggered->pfcp_ies.set(pfcp_create_pdr(new_dl));

    n4_triggered->pfcp_ies.set(pfcp_create_far(new_dl));
    if (upf_cfg.enable_qers())
      n4_triggered->pfcp_ies.set(pfcp_create_qer(new_dl));
    n4_triggered->pfcp_ies.set(pfcp_create_pdr(new_ul));
  }

  sps->get_session_handler()->set_qfis_to_be_updated(qfis_to_update);

  Logger::smf_app().info(
      "PCF-initiated N4 Session Modification: modify %zu, add %zu, "
      "remove %zu QoS flow(s)",
      delta.to_modify.size(), delta.to_add.size(), delta.to_remove.size());

  int ret = itti_inst->send_msg(n4_triggered);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_N4",
        n4_triggered->get_msg_name());
    return smf_procedure_code::ERROR;
  }
  return smf_procedure_code::OK;
}

//------------------------------------------------------------------------------
smf_procedure_code session_update_sm_context_procedure::run(
    const std::shared_ptr<itti_sbi_update_sm_context_request>& sm_context_req,
    std::shared_ptr<itti_sbi_update_sm_context_response> sm_context_resp,
    const std::shared_ptr<smf::smf_context>& sc) {
  // Handle SM update sm context request
  // The SMF initiates an N4 Session Modification procedure with the UPF. The
  // SMF provides AN Tunnel Info to the UPF as well as the corresponding
  // forwarding rules

  bool send_n4 = false;
  Logger::smf_app().info("Perform a procedure - Update SM Context Request");
  // TODO check if compatible with ongoing procedures if any
  // Get UPF node
  std::shared_ptr<smf_context_ref> scf = {};
  scid_t scid                          = {};
  try {
    scid = std::stoi(sm_context_req->scid);
  } catch (const std::exception& err) {
    Logger::smf_app().warn(
        "SM Context associated with this id %s does not exit!",
        sm_context_req->scid.c_str());
  }
  if (smf_app_inst->is_scid_2_smf_context(scid)) {
    scf = smf_app_inst->scid_2_smf_context(scid);
    // up_node_id = scf.get()->upf_node_id;
  } else {
    Logger::smf_app().warn(
        "SM Context associated with this id " SCID_FMT " does not exit!", scid);
    // TODO:
    return smf_procedure_code::ERROR;
  }

  std::shared_ptr<smf_pdu_session> sp = {};
  if (!sc->find_pdu_session(scf->pdu_session_id, sp)) {
    Logger::smf_app().warn("PDU session context does not exist!");
    return smf_procedure_code::ERROR;
  }

  std::shared_ptr<upf_graph> graph =
      sps->get_session_handler()->get_session_graph();

  if (!graph) {
    Logger::smf_app().warn("PDU session does not have a UPF association");
    return smf_procedure_code::ERROR;
  }

  //  TODO: UPF insertion in case of Handover

  graph->start_asynch_dfs_procedure(false);

  std::shared_ptr<pfcp_association> current_upf = {};
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges;
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges;
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges_to_update;
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges_to_update;

  if (get_next_upf(dl_edges, ul_edges, current_upf) !=
      smf_procedure_code::CONTINUE) {
    Logger::smf_app().error("DL Procedure Error: No UPF to select");
    return smf_procedure_code::ERROR;
  }

  oai::config::smf::upf upf_cfg = current_upf->get_upf_config();

  //-------------------
  n11_trigger           = sm_context_req;
  n11_triggered_pending = std::move(sm_context_resp);

  n4_triggered = std::make_shared<itti_n4_session_modification_request>(
      TASK_SMF_APP, TASK_SMF_N4);
  n4_triggered->seid    = sps->up_fseid.seid;
  n4_triggered->trxn_id = this->trxn_id;
  n4_triggered->r_endpoint =
      endpoint(current_upf->node_id.u1.ipv4_address, pfcp::default_port);

  // QoS Flow to be modified
  pdu_session_update_sm_context_request sm_context_req_msg =
      sm_context_req->req;
  std::vector<pfcp::qfi_t> list_of_qfis_to_be_modified = {};
  sm_context_req_msg.get_qfis(list_of_qfis_to_be_modified);

  sps->get_session_handler()->set_qfis_to_be_updated(
      list_of_qfis_to_be_modified);
  if (!list_of_qfis_to_be_modified.empty() &&
      (!is_qfi_served_in_edges(
           list_of_qfis_to_be_modified, dl_edges, dl_edges_to_update) ||
       !is_qfi_served_in_edges(
           list_of_qfis_to_be_modified, ul_edges, ul_edges_to_update))) {
    // TODO check on NAS, maybe can reject some QFIs and accept others?
    Logger::smf_app().error(
        "PDU Session establishment modification failed. Wrong QFI. Sending "
        "reject");
    n11_triggered_pending->res.set_cause(k5gsmCauseRequestRejectedUnspecified);
    return smf_procedure_code::ERROR;
  }

  Logger::smf_app().debug(
      "Session procedure type: %s",
      session_management_procedures_type_e2str
          .at(static_cast<int>(session_procedure_type))
          .c_str());

  pfcp::fteid_t gnb_fteid = {};
  sm_context_req_msg.get_dl_fteid(gnb_fteid);

  switch (session_procedure_type) {
    case session_management_procedures_type_e::
        PDU_SESSION_ESTABLISHMENT_UE_REQUESTED:
    case session_management_procedures_type_e::
        PDU_SESSION_MODIFICATION_SMF_REQUESTED:
    case session_management_procedures_type_e::
        PDU_SESSION_MODIFICATION_AN_REQUESTED:
    case session_management_procedures_type_e::
        PDU_SESSION_MODIFICATION_UE_INITIATED_STEP2: {
      for (const auto& dl_edge : dl_edges_to_update) {
        if (!gnb_fteid.v4 && !gnb_fteid.v6) {
          // No DL NG-U UP TNL Information from the RAN (optional in the
          // Modify Response, TS 38.413 §9.3.4.4): the DL tunnel is unchanged
          Logger::smf_app().debug(
              "QFI %d no new dl_fteid from the RAN, keeping the current one",
              dl_edge->qfi.qfi);
          continue;
        }
        if (gnb_fteid == dl_edge->next_hop_fteid) {
          Logger::smf_app().debug(
              "QFI %d dl_fteid unchanged", dl_edge->qfi.qfi);
          // return smf_procedure_code::OK;
          continue;
        } else {
          dl_edge->next_hop_fteid = gnb_fteid;
        }
      }
      return send_n4_session_modification_request(list_of_qfis_to_be_modified);
    }

    case session_management_procedures_type_e::HO_PATH_SWITCH_REQ:
    case session_management_procedures_type_e::N2_HO_PREPARATION_PHASE_STEP2: {
      for (const auto& dl_edge : dl_edges_to_update) {
        if (gnb_fteid == dl_edge->next_hop_fteid) {
          Logger::smf_app().debug(
              "QFI %d dl_fteid unchanged", dl_edge->qfi.qfi);
          return smf_procedure_code::OK;
        } else if (dl_edge->far_id.far_id != 0) {
          // Update DL F-TEID because of new info from gNB after handover
          // then tell it to UPF with Update FAR
          dl_edge->next_hop_fteid = gnb_fteid;
          n4_triggered->pfcp_ies.set(pfcp_update_far(dl_edge));
          if (upf_cfg.enable_qers()) {
            n4_triggered->pfcp_ies.set(pfcp_update_qer(dl_edge));
          }
          send_n4 = true;
        } else {
          // handover, but FAR ID is not existing yet, we create new one
          dl_edge->next_hop_fteid = gnb_fteid;
          n4_triggered->pfcp_ies.set(pfcp_create_far(dl_edge));
          if (upf_cfg.enable_qers()) {
            n4_triggered->pfcp_ies.set(pfcp_create_qer(dl_edge));
          }
          send_n4 = true;
        }
      }

      // for each UL edge we need to update or create the PDR
      for (auto& ul_edge : ul_edges_to_update) {
        if (ul_edge->pdr_id.rule_id != 0) {
          n4_triggered->pfcp_ies.set(pfcp_update_pdr(ul_edge));
          send_n4 = true;
        } else {
          n4_triggered->pfcp_ies.set(pfcp_create_pdr(ul_edge));
          send_n4 = true;
        }
      }
    } break;

    case session_management_procedures_type_e::
        SERVICE_REQUEST_UE_TRIGGERED_STEP2: {
      // here we only have to update first UPF, as we get new F-TEID from gNB,
      // basically just make new PDRs / FARs in DL
      for (const auto& dl_edge : dl_edges) {
        dl_edge->next_hop_fteid = gnb_fteid;
      }
      // At this stage, is the list of QFIs from NGAP always sent and should we
      // honor it? here we just update everything regardless of QFI
      std::vector<pfcp::qfi_t> empty_qfi_list;
      if (send_n4_session_modification_request(empty_qfi_list) ==
          smf_procedure_code::ERROR) {
        // nothing was put on the wire, so no N4 response will ever come back
        // to unregister this procedure: report the error to the caller
        return smf_procedure_code::ERROR;
      }

      // as the procedure is done at this point, we tell smf_context to not
      // continue
      return smf_procedure_code::OK;
    }

    case session_management_procedures_type_e::
        SERVICE_REQUEST_UE_TRIGGERED_STEP1: {
      Logger::smf_app().debug("SERVICE_REQUEST_UE_TRIGGERED_STEP1");

      // make PDR/FAR in UL
      // TODO do we still need this "trick" to increase precedence to not
      // confuse UPF?
      for (const auto& ul_edge : ul_edges_to_update) {
        ul_edge->precedence += 1;
        n4_triggered->pfcp_ies.set(pfcp_create_far(ul_edge));
        if (upf_cfg.enable_qers()) {
          n4_triggered->pfcp_ies.set(pfcp_create_qer(ul_edge));
        }
      }
      for (const auto& dl_edge : dl_edges_to_update) {
        dl_edge->precedence += 1;
        n4_triggered->pfcp_ies.set(pfcp_create_pdr(dl_edge));
      }
      // Re-enable also old URR
      if (current_upf->get_upf_config().enable_usage_reporting()) {
        n4_triggered->pfcp_ies.set(pfcp_create_urr(dl_edges_to_update[0]));
      }
      send_n4 = true;
    } break;

    case session_management_procedures_type_e::
        PDU_SESSION_RELEASE_AN_INITIATED: {
      Logger::smf_app().debug("PDU_SESSION_RELEASE_AN_INITIATED");
      const bool paging_enabled = smf_cfg->smf()->get_paging().enable();
      // An AN release during a page tears the edges down and zeroes the
      // uplink F-TEID, so the paging state has to be closed here - before the
      // removes below - or the next wake-up would advertise a dead tunnel.
      // The rule stays armed: it is still installed in the UPF. While the N2
      // response is awaited no N4 procedure of the page is outstanding, but
      // the rule has already reported, so it is replaced once the UPF accepts
      // this release. In the other stages the outstanding N4 procedure of the
      // page deals with the rule.
      if (paging_enabled) {
        const paging_stage_e stage_at_an_release = sps->get_paging_stage();
        if (stage_at_an_release != paging_stage_e::IDLE) {
          Logger::smf_app().error(
              "Paging: AN release for SEID " SEID_FMT
              " while a page is in flight (stage %s); abandoning the page",
              sps->seid,
              paging_stage_e2str.at(static_cast<int>(stage_at_an_release))
                  .c_str());
          m_rearm_paging =
              (stage_at_an_release == paging_stage_e::AWAITING_N2_SETUP_RSP);
          sps->end_paging(/* keep_armed = */ true);
        }
      }
      // Captured before the removes, and from ul_edges rather than from
      // ul_edges_to_update, which the QFI filter can leave empty: the paging
      // rule is session-wide.
      uint32_t paging_precedence = 0;
      std::string paging_nwi     = {};
      if (!ul_edges.empty()) {
        paging_precedence = ul_edges[0]->precedence;
        paging_nwi        = ul_edges[0]->nw_instance;
      }
      // With paging on, tear every edge down rather than the QFI-filtered
      // subset: a partial teardown leaves downlink PDRs competing with the
      // paging PDR and non-zero rule IDs behind, so the next paging cycle's N4
      // modifications would stack a duplicate on a live id, and the stale rule
      // would win for good.
      remove_pdrs_fars_qers(paging_enabled ? ul_edges : ul_edges_to_update);
      remove_pdrs_fars_qers(paging_enabled ? dl_edges : dl_edges_to_update);
      if (paging_enabled && sps->ipv4 && !ul_edges.empty() &&
          !sps->is_paging_armed()) {
        pfcp::far_id_t far_pg = sps->get_session_handler()->generate_far_id();
        pfcp::pdr_id_t pdr_pg = sps->get_session_handler()->generate_pdr_id();
        if (far_pg.far_id != 0 && pdr_pg.rule_id != 0) {
          n4_triggered->pfcp_ies.set(paging::make_paging_create_far(far_pg));
          n4_triggered->pfcp_ies.set(paging::make_paging_create_pdr(
              pdr_pg, far_pg, paging_precedence, sps->ipv4_address,
              paging_nwi));
          m_pending_paging_pdr_id = pdr_pg;
          m_pending_paging_far_id = far_pg;
        } else {
          Logger::smf_app().error(
              "Paging: no PDR/FAR id; not arming (SEID " SEID_FMT ")",
              sps->seid);
          sps->get_session_handler()->release_far_id(far_pg);
          sps->get_session_handler()->release_pdr_id(pdr_pg);
        }
      } else if (paging_enabled && sps->is_paging_armed()) {
        if (!m_rearm_paging) {
          Logger::smf_app().error(
              "Paging: SEID " SEID_FMT
              " is still armed from a previous, "
              "unanswered page; not arming again. It will not page until "
              "released.",
              sps->seid);
        }
      } else if (paging_enabled && !sps->ipv4) {
        // IPv6-only session: the PDI is IPv4-only
        Logger::smf_app().warn(
            "Paging: SEID " SEID_FMT
            " has no IPv4 address; not arming. IPv6 "
            "downlink data cannot page this session.",
            sps->seid);
      } else if (paging_enabled) {
        // Last arm of the chain: paging is on, the session has an IPv4
        // address and is not armed yet, so the only way the first arm can
        // have failed is an empty ul_edges - no N6 edge to take the
        // precedence and network instance from. Without this the session
        // would silently never page.
        Logger::smf_app().warn(
            "Paging: SEID " SEID_FMT
            " has no N6 (ul_edges) edge; not arming. This session will not "
            "page until it is re-established.",
            sps->seid);
      }
      send_n4 = true;
    } break;

    case session_management_procedures_type_e::
        PDU_SESSION_MODIFICATION_PCF_INITIATED: {
      // Build N4 Session Modification Request
      // CAVEAT: reuses/mutates session-graph edges — see the full caveat list
      //   in send_n4_pcf_initiated_modification().

      return send_n4_pcf_initiated_modification(policy_delta_upf);
    }

    default: {
      Logger::smf_app().error(
          "Update SM Context procedure: Unknown session management type %d",
          (int) session_procedure_type);
    }
  }

  if (send_n4) {
    Logger::smf_app().info(
        "Sending ITTI message %s to task TASK_SMF_N4",
        n4_triggered->get_msg_name());
    int ret = itti_inst->send_msg(n4_triggered);
    if (RETURNok != ret) {
      Logger::smf_app().error(
          "Could not send ITTI message %s to task TASK_SMF_N4",
          n4_triggered->get_msg_name());
      if (m_pending_paging_pdr_id.rule_id != 0) {
        // nothing was put on the wire: release the paging rule IDs here, they
        // would otherwise be lost together with this procedure
        Logger::smf_app().error(
            "Paging: nothing sent for SEID " SEID_FMT
            ", releasing the paging PDR %u / FAR %u",
            sps->seid, m_pending_paging_pdr_id.rule_id,
            m_pending_paging_far_id.far_id);
        sps->get_session_handler()->release_pdr_id(m_pending_paging_pdr_id);
        sps->get_session_handler()->release_far_id(m_pending_paging_far_id);
        m_pending_paging_pdr_id = {};
        m_pending_paging_far_id = {};
      }
      return smf_procedure_code::ERROR;
    }
  } else {
    Logger::smf_app().error(
        "Update SM Context procedure: There is no QoS flow to be modified");
    return smf_procedure_code::ERROR;
  }
  return smf_procedure_code::OK;
}

//------------------------------------------------------------------------------
void session_update_sm_context_procedure::abandon_paging_activation(
    const std::shared_ptr<smf::smf_context>& sc, const char* reason) {
  // The two call sites in shared code sit ahead of the switch on
  // session_procedure_type, in code run by every update procedure. Only the
  // STEP2 procedure that sends the downlink N4 modification owns the paging
  // cycle; anything else has to be a no-op here, or it would reset the state
  // underneath the page's real owner and leak the stored ids.
  if (session_procedure_type !=
      session_management_procedures_type_e::SERVICE_REQUEST_UE_TRIGGERED_STEP2)
    return;
  if (!smf_cfg->smf()->get_paging().enable()) return;
  if (!m_paging_removes_emitted and
      (sps->get_paging_stage() == paging_stage_e::IDLE)) {
    // an ordinary, non-paged UE-triggered service request: nothing of the
    // paging machinery was ever taken, so nothing may be given back here
    return;
  }
  Logger::smf_app().error(
      "Paging: abandoning the user-plane activation of SEID " SEID_FMT
      " (%s); the user plane stays down",
      sps->seid, reason);
  // The session was left ACTIVATING before the N1N2 transfer, and DEACTIVATED
  // is the only state a page can start from: without this it could never be
  // paged again.
  sps->set_upCnx_state(upCnx_state_e::UPCNX_STATE_DEACTIVATED);
  if (m_paging_removes_emitted) {
    // The pair can never fire again (notified_cp is latched on the PDR), and
    // leaving it armed would stop the AN-release path from arming a fresh one
    // for the rest of the session: give the ids back and forget the pair.
    pfcp::pdr_id_t paging_pdr_id = {};
    pfcp::far_id_t paging_far_id = {};
    sps->get_session_handler()->get_paging_rule_ids(
        paging_pdr_id, paging_far_id);
    Logger::smf_app().error(
        "Paging: releasing the paging PDR %u / FAR %u of SEID " SEID_FMT,
        paging_pdr_id.rule_id, paging_far_id.far_id, sps->seid);
    if (paging_pdr_id.rule_id != 0)
      sps->get_session_handler()->release_pdr_id(paging_pdr_id);
    if (paging_far_id.far_id != 0)
      sps->get_session_handler()->release_far_id(paging_far_id);
    sps->get_session_handler()->clear_paging_rule_ids();
  }
  // keep_armed = false clears paging_armed in the same critical section as
  // the stage: the failure counterpart of commit_paging_activated().
  sps->end_paging(/* keep_armed = */ false);

  // Install a fresh paging rule, so that the next downlink packet pages again
  auto proc = std::make_shared<session_paging_rearm_procedure>(sps);
  std::shared_ptr<smf_procedure> sproc = proc;
  sc->insert_procedure(sproc);
  if (proc->run() != smf_procedure_code::CONTINUE) {
    Logger::smf_app().error(
        "Paging: could not re-arm the paging rule of SEID " SEID_FMT,
        sps->seid);
    sc->remove_procedure(sproc.get());
  }
}

//------------------------------------------------------------------------------
smf_procedure_code session_update_sm_context_procedure::handle_itti_msg(
    itti_n4_session_modification_response& resp,
    std::shared_ptr<smf::smf_context> sc) {
  Logger::smf_app().info(
      "Handle N4 Session Modification Response (PDU Session Id %d)",
      n11_trigger->req.get_pdu_session_id());

  pfcp::cause_t cause = {};
  resp.pfcp_ies.get(cause);

  n11_triggered_pending->res.set_cause(k5gsmCauseRequestRejectedUnspecified);

  if (cause.cause_value != CAUSE_VALUE_REQUEST_ACCEPTED) {
    // Special handling for PCF-initiated modifications: don't release session,
    // build failure report and respond to PCF
    if (session_procedure_type == session_management_procedures_type_e::
                                      PDU_SESSION_MODIFICATION_PCF_INITIATED) {
      Logger::smf_app().warn(
          "N4 Session Modification rejected by UPF (cause=%d) for "
          "PCF-initiated "
          "modification, building failure report",
          cause.cause_value);

      smf_policy_report n4_failure_report =
          smf_policy_manager::build_n4_failure_report(
              cause.cause_value, policy_delta_upf);
      partial_success_report.merge(n4_failure_report);

      // Release QFI reservations
      if (sps && sps->get_session_handler()) {
        for (const auto& change : policy_delta_upf.to_add) {
          if (change.qfi != 0) {
            sps->get_session_handler()->get_session_graph()->release_qfi(
                change.qfi);
          }
        }
      }

      staged_new_edges.clear();
      staged_modified_edges.clear();
      // The UPF kept the flows, so the graph must keep their edges too
      staged_removed_edges.clear();
      sps->get_session_handler()->clear_qos_flows_to_be_released();

      smf_app_inst->trigger_sm_policy_update_notify_error_response(
          oai::common::sbi::http_status_code::INTERNAL_SERVER_ERROR,
          smf_server_application_error_e::RULE_PERMANENT_ERROR,
          partial_success_report.rule_reports,
          partial_success_report.session_rule_reports, n11_trigger->pid);

      return smf_procedure_code::ERROR;
    } else {
      // the early return below makes the per-type cases unreachable, so the
      // paging clean-up has to happen here
      if (session_procedure_type == session_management_procedures_type_e::
                                        PDU_SESSION_RELEASE_AN_INITIATED) {
        if (m_pending_paging_pdr_id.rule_id != 0) {
          // the UPF refused the whole message, so the paging rule is not live
          Logger::smf_app().error(
              "Paging: SEID " SEID_FMT
              " could not be armed, UPF cause %d; releasing PDR %u / FAR %u",
              sps->seid, cause.cause_value, m_pending_paging_pdr_id.rule_id,
              m_pending_paging_far_id.far_id);
          sps->get_session_handler()->release_pdr_id(m_pending_paging_pdr_id);
          sps->get_session_handler()->release_far_id(m_pending_paging_far_id);
          sps->get_session_handler()->clear_paging_rule_ids();
          sps->set_paging_armed(false);
          m_pending_paging_pdr_id = {};
          m_pending_paging_far_id = {};
        }
      } else if (
          m_paging_removes_emitted &&
          session_procedure_type == session_management_procedures_type_e::
                                        SERVICE_REQUEST_UE_TRIGGERED_STEP2) {
        // The UPF rejected a downlink N4 modification that carried the paging
        // Removes. The session itself is intact, it simply is not up, so the
        // AMF must NOT be told the SM context is RELEASED: return early,
        // before the status change below. m_paging_removes_emitted is the
        // exact qualifier: it is true only if this very procedure put the
        // paging Removes on the wire, i.e. only if (paging enabled) &&
        // (session armed) && (type == STEP2). With the feature off, or on an
        // ordinary non-paged UE-triggered service request, this arm does NOT
        // fire and control falls through to the RELEASED notification + ERROR
        // return below, unchanged from before paging support.
        Logger::smf_app().error(
            "Paging: the UPF rejected the downlink N4 modification of "
            "SEID " SEID_FMT " with cause %d",
            sps->seid, cause.cause_value);
        abandon_paging_activation(sc, "the UPF rejected the N4 modification");
        // An ACCEPTED 5GSM cause on purpose: send_pdu_session_update_response()
        // gates its whole switch on it, and a rejected one would force a 406
        // and throw the 200 OK DEACTIVATED / INSUFFICIENT_UP_RESOURCES answer
        // away.
        n11_triggered_pending->res.set_cause(k5gsmCauseRequestAccepted);
        n11_triggered_pending->res.set_http_code(
            oai::common::sbi::http_status_code::OK);
        return smf_procedure_code::OK;
      }

      // Original behavior for non-PCF-initiated: release session
      // Nsmf_PDUSession_SMContextStatusNotify: If the PDU Session establishment
      // is not successful, the SMF informs the AMF by invoking
      // Nsmf_PDUSession_SMContextStatusNotify (Release). The
      // SMF also releases any N4 session(s) created, any PDU Session address if
      // allocated (e.g. IP address) and releases the association with PCF, if
      // any. see step 18, section 4.3.2.2.1@3GPP TS 23.502)

      scid_t scid = {};
      try {
        scid = std::stoi(n11_trigger->scid);
      } catch (const std::exception& err) {
        Logger::smf_app().warn(
            "SM Context associated with this id %s does not exit!",
            n11_trigger->scid.c_str());
      }
      sc->handle_sm_context_status_change(scid, "RELEASED");

      return smf_procedure_code::ERROR;
    }
  }

  n11_triggered_pending->res.set_cause(k5gsmCauseRequestAccepted);

  std::shared_ptr<pfcp_association> current_upf = {};
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges{};
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges{};

  if (get_current_upf(dl_edges, ul_edges, current_upf) ==
      smf_procedure_code::ERROR) {
    Logger::smf_app().error("SMF DL procedure: Could not get current UPF");
    // This ERROR return is ahead of the switch below, so nothing else would
    // close the paging stage: it would stay AWAITING_DOWNLINK_N4_RSP and every
    // later page would be refused as busy.
    abandon_paging_activation(sc, "the current UPF could not be resolved");
    // TODO is this enough as an error message? We have cause 31 but not
    // values
    return smf_procedure_code::ERROR;
  }

  if (session_procedure_type == session_management_procedures_type_e::
                                    PDU_SESSION_MODIFICATION_PCF_INITIATED) {
    std::shared_ptr<upf_graph> graph =
        sps->get_session_handler()->get_session_graph();

    for (const auto& [edge, change] : staged_modified_edges) {
      edge->qos_profile      = change.qos_profile;
      edge->flow_information = change.flow_information;
      edge->precedence       = change.precedence;
    }
    staged_modified_edges.clear();

    // Associate UPF-allocated F-TEIDs with the staged access (N3/N9) edges.
    // Those are the DL edges (pair.first), the ones we built the PDRs from,
    // same as in the establishment path.
    std::vector<std::shared_ptr<qos_upf_edge>> staged_dl_edges;
    for (const auto& pair : staged_new_edges) {
      staged_dl_edges.push_back(pair.first);
    }
    associate_fteid_with_created_pdrs(
        resp.pfcp_ies.created_pdrs, staged_dl_edges);

    // COMMIT staged edges to active upf_graph
    if (graph) {
      for (const auto& pair : staged_new_edges) {
        graph->add_qos_flow_edge(current_upf, pair.first);   // DL Edge
        graph->add_qos_flow_edge(current_upf, pair.second);  // UL Edge
        graph->add_to_current_edges_cache(pair.first, pair.second);

        // Update local lists so the NAS validation checks below pass
        dl_edges.push_back(pair.first);
        ul_edges.push_back(pair.second);
      }
    }

    // 3. Commit policy decision and clear staged edges
    if (pending_policy_decision.has_value() && sps && sps->policy_ptr) {
      sps->policy_ptr->decision = pending_policy_decision.value();
    }
    staged_new_edges.clear();

    // 4. The UPF removed the PDR/FAR/QER of the released flows, so drop them
    // from the local forwarding state as well. The N1/N2 delete descriptors
    // built further down still come from the session handler's release list,
    // which is cleared only once that content exists.
    commit_staged_flow_removals();
  }

  // list of accepted QFI(s) and AN Tunnel Info corresponding to the PDU
  // Session
  std::vector<pfcp::qfi_t> list_of_qfis_to_be_modified = {};
  n11_trigger->req.get_qfis(list_of_qfis_to_be_modified);

  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges_to_update{};
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges_to_update{};

  // TODO put in helper function or make a get_current_upf with this
  if (!is_qfi_served_in_edges(
          list_of_qfis_to_be_modified, dl_edges, dl_edges_to_update) ||
      !is_qfi_served_in_edges(
          list_of_qfis_to_be_modified, ul_edges, ul_edges_to_update)) {
    // TODO check on NAS, maybe can reject some QFIs and accept others?
    Logger::smf_app().error(
        "PDU Session establishment modification failed. Wrong QFI. Sending "
        "reject");
    // As above: close the paging stage before this early return.
    abandon_paging_activation(sc, "the N4 response did not serve every QFI");
    n11_triggered_pending->res.set_cause(k5gsmCauseRequestRejectedUnspecified);
    return smf_procedure_code::ERROR;
  }

  bool continue_n4 = true;

  Logger::smf_app().debug(
      "Session procedure type: %s",
      session_management_procedures_type_e2str
          .at(static_cast<int>(session_procedure_type))
          .c_str());

  nlohmann::json json_data = {};
  std::map<uint8_t, qos_flow_context_updated> qos_flow_context_to_be_updateds =
      {};
  n11_triggered_pending->res.get_all_qos_flow_context_updateds(
      qos_flow_context_to_be_updateds);
  n11_triggered_pending->res.remove_all_qos_flow_context_updateds();
  for (const auto& it : qos_flow_context_to_be_updateds)
    Logger::smf_app().debug("QoS Flow context to be modified QFI %d", it.first);

  switch (session_procedure_type) {
    case session_management_procedures_type_e::
        PDU_SESSION_ESTABLISHMENT_UE_REQUESTED:
    case session_management_procedures_type_e::
        PDU_SESSION_MODIFICATION_SMF_REQUESTED:
    case session_management_procedures_type_e::
        PDU_SESSION_MODIFICATION_AN_REQUESTED:
    case session_management_procedures_type_e::
        SERVICE_REQUEST_UE_TRIGGERED_STEP2:
    case session_management_procedures_type_e::
        PDU_SESSION_MODIFICATION_UE_INITIATED_STEP2: {
      std::vector<pfcp::qfi_t> used_qfis = associate_fteid_with_created_pdrs(
          resp.pfcp_ies.created_pdrs, ul_edges_to_update);
      // if it is not empty, we have created PDR with F-TEID in PDU session
      // modification
      if (!used_qfis.empty()) {
        check_if_all_qfis_are_handled(list_of_qfis_to_be_modified, used_qfis);
      }
      continue_n4 = true;
      /* the difference between normal PDU session establishment and HO is:
       * in PDU sess establishment, we have to make DL tunnels for all UPFs,
       * e.g. in ULCL or other modes When we have a handover (at least in SCC 1)
       * we only change the first UPF
       */

      // This case body is shared by five procedure types, so everything below
      // is qualified by the procedure type: an unrelated completion must not
      // release the paging ids or close the stage under a running page.
      if (session_procedure_type == session_management_procedures_type_e::
                                        SERVICE_REQUEST_UE_TRIGGERED_STEP2) {
        if (m_paging_removes_emitted) {
          // Only now is it known that the UPF applied the two Removes, so
          // only now may the ids go back to the pool.
          pfcp::pdr_id_t paging_pdr_id = {};
          pfcp::far_id_t paging_far_id = {};
          sps->get_session_handler()->get_paging_rule_ids(
              paging_pdr_id, paging_far_id);
          if (paging_pdr_id.rule_id != 0)
            sps->get_session_handler()->release_pdr_id(paging_pdr_id);
          if (paging_far_id.far_id != 0)
            sps->get_session_handler()->release_far_id(paging_far_id);
          sps->get_session_handler()->clear_paging_rule_ids();
          Logger::smf_app().info(
              "Paging: the paging rule of SEID " SEID_FMT
              " is removed from the UPF (PDR %u / FAR %u released)",
              sps->seid, paging_pdr_id.rule_id, paging_far_id.far_id);
          // m_paging_removes_emitted stays true so that a re-entry of
          // send_n4_session_modification_request() does not re-send the
          // Removes to a further UPF that never held them.
        }
        // The end state is published in one critical section: end_paging()
        // followed by set_upCnx_state(ACTIVATED) would expose an idle stage on
        // a session still reading ACTIVATING, and a duplicate setup response
        // landing on the HTTP/2 thread would then be accepted and re-create
        // the rules on live ids. Clearing paging_armed is also what lets the
        // next AN release arm a fresh pair, i.e. makes the session pageable.
        if (smf_cfg->smf()->get_paging().enable()) {
          sps->commit_paging_activated();
        } else {
          // Feature off: close the stage without touching the armed flag.
          sps->end_paging(/* keep_armed = */ sps->is_paging_armed());
        }
      }
    } break;
    case session_management_procedures_type_e::HO_PATH_SWITCH_REQ:
    case session_management_procedures_type_e::N2_HO_PREPARATION_PHASE_STEP2: {
      std::vector<pfcp::qfi_t> used_qfis = associate_fteid_with_created_pdrs(
          resp.pfcp_ies.created_pdrs, ul_edges_to_update);
      if (!used_qfis.empty()) {
        check_if_all_qfis_are_handled(list_of_qfis_to_be_modified, used_qfis);
      }
      continue_n4 = false;
    } break;

    case session_management_procedures_type_e::
        SERVICE_REQUEST_UE_TRIGGERED_STEP1: {
      Logger::smf_app().debug(
          "PDU Session Update SM Context, SERVICE_REQUEST_UE_TRIGGERED_STEP1");

      std::vector<pfcp::qfi_t> used_qfis = associate_fteid_with_created_pdrs(
          resp.pfcp_ies.created_pdrs, dl_edges_to_update);

      check_if_all_qfis_are_handled(list_of_qfis_to_be_modified, used_qfis);
      // we just update N3 interface
      continue_n4 = false;

    } break;

    case session_management_procedures_type_e::
        PDU_SESSION_RELEASE_AN_INITIATED: {
      Logger::smf_app().debug("PDU_SESSION_RELEASE_AN_INITIATED");

      for (const auto& it : qos_flow_context_to_be_updateds) {
        Logger::smf_app().debug(
            "QoS Flow context to be modified QFI %d", it.first);
        // sps->remove_qos_flow(it.second.qfi);
      }
      // Mark as deactivated
      sps->set_upCnx_state(upCnx_state_e::UPCNX_STATE_DEACTIVATED);

      if (m_pending_paging_pdr_id.rule_id != 0) {
        // the UPF accepted the message, so the paging rule is live now
        sps->get_session_handler()->set_paging_rule_ids(
            m_pending_paging_pdr_id, m_pending_paging_far_id);
        sps->set_paging_armed(true);
        Logger::smf_app().info(
            "Paging armed for SEID " SEID_FMT " (PDR %u / FAR %u)", sps->seid,
            m_pending_paging_pdr_id.rule_id, m_pending_paging_far_id.far_id);
      }
      if (m_rearm_paging) {
        // The paging rule has already reported, so replace it to let the next
        // downlink packet page again
        auto proc = std::make_shared<session_paging_rearm_procedure>(sps);
        std::shared_ptr<smf_procedure> sproc = proc;
        sc->insert_procedure(sproc);
        if (proc->run() != smf_procedure_code::CONTINUE) {
          Logger::smf_app().error(
              "Paging: could not replace the paging rule of SEID " SEID_FMT,
              sps->seid);
          sc->remove_procedure(sproc.get());
        }
      }

      json_data["upCnxState"] = "DEACTIVATED";
      n11_triggered_pending->res.set_json_data(json_data);
      // we just update N3 interface
      continue_n4 = false;
    } break;

    case session_management_procedures_type_e::
        PDU_SESSION_MODIFICATION_PCF_INITIATED: {
      // N4 Session Modification Logic
      // This handles the UPF response after N4 Session Modification Request
      //
      // Standards:
      //   - TS 29.244 §7.5.4 (PFCP Session Modification Request/Response)
      //   - TS 29.512 §4.2.3.2 (Npcf_SMPolicyControl_UpdateNotify)
      //   - TS 23.502 §4.3.3 (PDU Session Modification procedures)
      //   - TS 38.413 §9.3.4.3 (PDU Session Resource Modify Request Transfer -
      //   N2)
      continue_n4 = false;

      // TODO [QOS-PAGING]: Check UE CM state (CM-IDLE vs CM-CONNECTED)
      // [TS 23.501 §5.3.2] Build paging assistance data for CM-IDLE UE
      // [TS 23.501 §5.4.3.1, §5.4.3.2] Currently assumes CM-CONNECTED and sends
      // direct N1N2MessageTransfer. If sps->get_upCnx_state() ==
      // UPCNX_STATE_DEACTIVATED (CM-IDLE):
      //   1. Build Paging Assistance Data (5QI, ARP, PPI) [TS 23.501 §5.4.3.1].
      //   2. Send N1N2MessageTransfer with Paging Assistance Data to AMF.
      //   3. Store pending modification in session context until UE sends
      //   Service Request.
      if (sps->get_upCnx_state() == upCnx_state_e::UPCNX_STATE_DEACTIVATED) {
        Logger::smf_app().warn(
            "UE is in CM-IDLE state (upCnxState: DEACTIVATED). "
            "Network-requested QoS modification requires Paging.");
      } else {
        std::shared_ptr<itti_nx_trigger_pdu_session_modification> n1n2_trigger =
            std::make_shared<itti_nx_trigger_pdu_session_modification>(
                TASK_SMF_APP, TASK_SMF_SBI);
        n1n2_trigger->http_version = n11_trigger->http_version;
        n1n2_trigger->msg.set_supi(sc->get_supi());
        n1n2_trigger->msg.set_dnn(sps->get_dnn());
        n1n2_trigger->msg.set_pdu_session_id(sps->get_pdu_session_id());
        n1n2_trigger->msg.set_snssai(sps->get_snssai());

        for (const auto& change : policy_delta_upf.to_add) {
          n1n2_trigger->msg.add_qfi(change.qfi);
        }
        for (const auto& change : policy_delta_upf.to_modify) {
          n1n2_trigger->msg.add_qfi(change.qfi);
        }
        Logger::smf_app().info(
            "PCF-initiated: triggering N1N2MessageTransfer to AMF "
            "for %zu QoS flow(s)",
            list_of_qfis_to_be_modified.size());
        sc->handle_pdu_session_modification_network_requested(n1n2_trigger);
      }

      // The N1 QoS rule / flow description deletions and the N2 QoS Flow To
      // Release List have been built above, so the release list has served
      // its purpose. Without this it survives into the next procedure and
      // re-advertises flows that are already gone.
      sps->get_session_handler()->clear_qos_flows_to_be_released();
    } break;

    default: {
      Logger::smf_app().error(
          "Update SM Context procedure: Unknown session management type %d",
          (int) session_procedure_type);
    }
  }

  std::shared_ptr<pfcp_association> next_upf = {};
  std::vector<std::shared_ptr<qos_upf_edge>> next_dl_edges{};
  std::vector<std::shared_ptr<qos_upf_edge>> next_ul_edges{};

  if (continue_n4 && get_next_upf(next_dl_edges, next_ul_edges, next_upf) ==
                         smf_procedure_code::CONTINUE) {
    return send_n4_session_modification_request(list_of_qfis_to_be_modified);
  }

  for (const auto& flow :
       sps->get_session_handler()->get_qos_flows_context_updated()) {
    n11_triggered_pending->res.add_qos_flow_context_updated(flow);
  }

  // n11_triggered_pending->res.set_cause(cause.cause_value);
  n11_triggered_pending->res.set_http_code(
      oai::common::sbi::http_status_code::OK);

  return smf_procedure_code::OK;
}

//------------------------------------------------------------------------------
void session_update_sm_context_procedure::commit_staged_flow_removals() {
  if (staged_removed_edges.empty()) return;

  std::shared_ptr<upf_graph> graph =
      sps->get_session_handler()->get_session_graph();

  std::set<uint8_t> released_qfis = {};
  for (const auto& edge : staged_removed_edges) {
    if (!edge) continue;
    if (edge->default_qos) {
      // The default flow lives as long as the PDU session, a PCC rule must
      // never map onto it.
      Logger::smf_app().error(
          "Refusing to release the default QoS flow (QFI %d)", edge->qfi.qfi);
      continue;
    }
    released_qfis.insert(edge->qfi.qfi);
    // Any shared_ptr still held elsewhere must not keep stale rule IDs
    edge->clear_session();
  }
  staged_removed_edges.clear();

  if (!graph) {
    Logger::smf_app().warn(
        "No session graph available, cannot release %zu QoS flow(s)",
        released_qfis.size());
    return;
  }

  for (const auto& qfi : released_qfis) {
    graph->remove_qos_flow_edge(qfi);
    // Frees the QFI for reuse and drops every PCC rule mapped onto it
    graph->release_qfi(qfi);
    Logger::smf_app().info("Released QoS flow QFI %d", qfi);
  }
}

//------------------------------------------------------------------------------
void session_update_sm_context_procedure::remove_pdrs_fars_qers(
    const std::vector<std::shared_ptr<qos_upf_edge>>& edges) {
  for (const auto& edge : edges) {
    if (edge->pdr_id.rule_id != 0) {
      n4_triggered->pfcp_ies.set(pfcp_remove_pdr(edge));
    }
    if (edge->far_id.far_id != 0) {
      n4_triggered->pfcp_ies.set(pfcp_remove_far(edge));
    }
    if (edge->qer_id.qer_id != 0) {
      n4_triggered->pfcp_ies.set(pfcp_remove_qer(edge));
    }
    edge->clear_session();
  }
}

//------------------------------------------------------------------------------
smf_procedure_code
session_release_sm_context_procedure::send_n4_session_deletion_request() {
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges;
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges;
  std::shared_ptr<pfcp_association> current_upf = {};

  if (get_current_upf(dl_edges, ul_edges, current_upf) ==
      smf_procedure_code::ERROR) {
    return smf_procedure_code::ERROR;
  }

  n4_triggered = std::make_shared<itti_n4_session_deletion_request>(
      TASK_SMF_APP, TASK_SMF_N4);
  n4_triggered->seid    = sps->up_fseid.seid;
  n4_triggered->trxn_id = this->trxn_id;
  n4_triggered->r_endpoint =
      endpoint(current_upf->node_id.u1.ipv4_address, pfcp::default_port);

  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_N4",
      n4_triggered->get_msg_name());
  int ret = itti_inst->send_msg(n4_triggered);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_N4",
        n4_triggered->get_msg_name());
    return smf_procedure_code::ERROR;
  }
  return smf_procedure_code::CONTINUE;
}

//------------------------------------------------------------------------------
smf_procedure_code session_release_sm_context_procedure::run(
    const std::shared_ptr<itti_sbi_release_sm_context_request>& sm_context_req,
    std::shared_ptr<itti_sbi_release_sm_context_response> sm_context_res,
    const std::shared_ptr<smf::smf_context>& sc) {
  Logger::smf_app().info("Release SM Context Request");
  // TODO check if compatible with ongoing procedures if any
  pfcp::node_id_t up_node_id = {};
  // Get UPF node
  std::shared_ptr<smf_context_ref> scf = {};
  scid_t scid                          = {};
  try {
    scid = std::stoi(sm_context_req->scid);
  } catch (const std::exception& err) {
    Logger::smf_app().warn(
        "SM Context associated with this id %s does not exit!",
        sm_context_req->scid.c_str());
  }
  if (smf_app_inst->is_scid_2_smf_context(scid)) {
    scf = smf_app_inst->scid_2_smf_context(scid);
    // up_node_id = scf.get()->upf_node_id;
  } else {
    Logger::smf_app().warn(
        "SM Context associated with this id " SCID_FMT " does not exit!", scid);
    // TODO:
    return smf_procedure_code::ERROR;
  }

  std::shared_ptr<smf_pdu_session> sp = {};
  if (!sc->find_pdu_session(scf->pdu_session_id, sp)) {
    Logger::smf_app().warn("PDU session context does not exist!");
    return smf_procedure_code::ERROR;
  }

  std::shared_ptr<upf_graph> graph =
      sp->get_session_handler()->get_session_graph();

  if (!graph) {
    Logger::smf_app().warn("PDU session does not have a UPF association");
    return smf_procedure_code::ERROR;
  }
  // we start from the access nodes, because we have only ULCLs we don't have
  // the situation that one UPF is returned more than once
  graph->start_asynch_dfs_procedure(false);

  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges;
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges;
  std::shared_ptr<pfcp_association> current_upf = {};
  if (get_next_upf(dl_edges, ul_edges, current_upf) ==
      smf_procedure_code::ERROR) {
    return smf_procedure_code::ERROR;
  }

  n11_trigger           = sm_context_req;
  n11_triggered_pending = std::move(sm_context_res);
  return send_n4_session_deletion_request();
}

//------------------------------------------------------------------------------
smf_procedure_code session_release_sm_context_procedure::handle_itti_msg(
    itti_n4_session_deletion_response& resp,
    std::shared_ptr<smf::smf_context> sc) {
  Logger::smf_app().info(
      "Handle itti_n4_session_deletion_response (Release SM Context "
      "Request): "
      "pdu-session-id %d",
      n11_trigger->req.get_pdu_session_id());

  pfcp::cause_t cause = {};
  resp.pfcp_ies.get(cause);

  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges;
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges;
  std::shared_ptr<pfcp_association> current_upf = {};
  if (get_next_upf(dl_edges, ul_edges, current_upf) ==
      smf_procedure_code::CONTINUE) {
    // If we have to continue, we ignore the PFCP error code, because we
    // should at least remove other UPF sessions
    return send_n4_session_deletion_request();
  }

  if (cause.cause_value == CAUSE_VALUE_REQUEST_ACCEPTED) {
    n11_triggered_pending->res.set_cause(k5gsmCauseRequestAccepted);
    Logger::smf_app().info("PDU Session Release SM Context accepted by UPFs");
    return smf_procedure_code::OK;
  } else {
    n11_triggered_pending->res.set_cause(k5gsmCauseRequestRejectedUnspecified);
    // We cannot return an error here, because we need to delete all the UPFs
    return smf_procedure_code::ERROR;
  }

  // TODO:
  /* If it is the last PDU Session the SMF is handling for the UE for the
   associated (DNN, S- NSSAI), the SMF unsubscribes from Session Management
   Subscription data changes notification with the UDM by means of the
   Nudm_SDM_Unsubscribe service operation. The SMF invokes the
   Nudm_UECM_Deregistration service operation so that the UDM removes the
   association it had stored between the SMF identity and the associated DNN
   and PDU Session Id
   */
}

//------------------------------------------------------------------------------
smf_procedure_code
session_network_triggered_service_request_procedure::prime_graph_cursor() {
  std::shared_ptr<upf_graph> graph =
      sps->get_session_handler()->get_session_graph();

  if (!graph) {
    Logger::smf_app().warn("PDU session does not have a UPF association");
    return smf_procedure_code::ERROR;
  }

  // false: start the DFS at the ACCESS (N3) nodes, as every other downlink
  // procedure does
  graph->start_asynch_dfs_procedure(false);

  if (get_next_upf(m_dl_edges, m_ul_edges, m_current_upf) !=
      smf_procedure_code::CONTINUE) {
    Logger::smf_app().error("Paging: no UPF to select");
    return smf_procedure_code::ERROR;
  }

  Logger::smf_app().info(
      "Paging: selected UPF %s, %zu N3 edge(s), %zu N6 edge(s)",
      m_current_upf->node_id.toString().c_str(), m_dl_edges.size(),
      m_ul_edges.size());

  if (m_dl_edges.empty() || m_ul_edges.empty()) {
    Logger::smf_app().error(
        "Paging: the selected UPF has no N3 or no N6 edge; nothing to set up");
    return smf_procedure_code::ERROR;
  }

  // Read the configuration gates now, while the association is in hand:
  // send_n4_uplink_modification() never takes the graph cursor or the
  // association again
  const oai::config::smf::upf& upf_cfg = m_current_upf->get_upf_config();
  m_upf_enable_qers                    = upf_cfg.enable_qers();
  m_upf_enable_usage_reporting         = upf_cfg.enable_usage_reporting();

  return smf_procedure_code::OK;
}

//------------------------------------------------------------------------------
void session_network_triggered_service_request_procedure::clear_cached_edges() {
  for (const auto& edge : m_dl_edges) {
    if (edge) edge->clear_session();
  }
  for (const auto& edge : m_ul_edges) {
    if (edge) edge->clear_session();
  }
}

//------------------------------------------------------------------------------
smf_procedure_code session_network_triggered_service_request_procedure::
    send_n4_uplink_modification() {
  Logger::smf_app().debug(
      "Paging: send the uplink N4 Session Modification Request for "
      "SEID " SEID_FMT,
      sps->up_fseid.seid);

  m_n4_triggered = std::make_shared<itti_n4_session_modification_request>(
      TASK_SMF_APP, TASK_SMF_N4);
  m_n4_triggered->seid    = sps->up_fseid.seid;
  m_n4_triggered->trxn_id = this->trxn_id;
  m_n4_triggered->r_endpoint =
      endpoint(m_current_upf->node_id.u1.ipv4_address, pfcp::default_port);

  // m_ul_edges are the N6 edges and carry the uplink FAR (Destination
  // Interface = CORE): the vectors are named after the FAR, not the PDR
  // TODO do we still need this "trick" to increase precedence to not confuse
  // UPF?
  for (const auto& ul_edge : m_ul_edges) {
    ul_edge->precedence += 1;
    m_n4_triggered->pfcp_ies.set(pfcp_create_far(ul_edge));
    if (m_upf_enable_qers) {
      m_n4_triggered->pfcp_ies.set(pfcp_create_qer(ul_edge));
    }
  }
  // m_dl_edges are the N3 edges and carry the uplink PDR. Every rule ID is
  // zero after the AN release, so the F-TEID is asked for with CH = 1 and the
  // UPF allocates it
  for (const auto& dl_edge : m_dl_edges) {
    dl_edge->precedence += 1;
    m_n4_triggered->pfcp_ies.set(pfcp_create_pdr(dl_edge));
  }
  // Re-enable also old URR
  if (m_upf_enable_usage_reporting) {
    m_n4_triggered->pfcp_ies.set(pfcp_create_urr(m_dl_edges[0]));
  }

  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_N4",
      m_n4_triggered->get_msg_name());
  int ret = itti_inst->send_msg(m_n4_triggered);
  if (RETURNok != ret) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_N4",
        m_n4_triggered->get_msg_name());
    // Nothing reached the wire, but the builders assigned the rule IDs at
    // build time: give them back, otherwise a later message would Remove
    // rules the UPF does not hold (cause 73) and abort before its Creates
    for (const auto& edge : m_ul_edges) {
      if (!edge) continue;
      if (edge->far_id.far_id != 0)
        sps->get_session_handler()->release_far_id(edge->far_id);
      if (edge->qer_id.qer_id != 0)
        sps->get_session_handler()->release_qer_id(edge->qer_id);
    }
    for (const auto& edge : m_dl_edges) {
      if (!edge) continue;
      if (edge->pdr_id.rule_id != 0)
        sps->get_session_handler()->release_pdr_id(edge->pdr_id);
      if (edge->urr_id.urr_id != 0)
        sps->get_session_handler()->release_urr_id(edge->urr_id);
    }
    clear_cached_edges();
    return smf_procedure_code::ERROR;
  }
  return smf_procedure_code::CONTINUE;
}

//------------------------------------------------------------------------------
smf_procedure_code session_network_triggered_service_request_procedure::run(
    std::shared_ptr<smf::smf_context> sc) {
  Logger::smf_app().info(
      "Perform a procedure - Network-triggered Service Request (paging) for "
      "SEID " SEID_FMT,
      sps->seid);

  if (prime_graph_cursor() != smf_procedure_code::OK) {
    return smf_procedure_code::ERROR;
  }
  return send_n4_uplink_modification();
}

//------------------------------------------------------------------------------
smf_procedure_code
session_network_triggered_service_request_procedure::abandon_page(
    std::shared_ptr<smf::smf_context> sc) {
  sps->set_upCnx_state(upCnx_state_e::UPCNX_STATE_DEACTIVATED);
  // The UPF applies the IE blocks of a message in order and without rollback,
  // so an unknown prefix of the uplink rules may be live while the edges hold
  // the ids the builders assigned. Zeroing the PFCP session state of the
  // cached edges makes the next Create a clean one, with fresh rule IDs and a
  // fresh CH = 1 F-TEID. The IDs are not given back to the generators: the UPF
  // may still hold rules carrying them, and they would be handed out again.
  clear_cached_edges();
  sps->end_paging(/* keep_armed = */ true);

  // The paging rule has already reported, so replace it to let the next
  // downlink packet page again
  auto proc = std::make_shared<session_paging_rearm_procedure>(sps);
  std::shared_ptr<smf_procedure> sproc = proc;
  sc->insert_procedure(sproc);
  if (proc->run() != smf_procedure_code::CONTINUE) {
    Logger::smf_app().error(
        "Paging: could not replace the paging rule of SEID " SEID_FMT,
        sps->seid);
    sc->remove_procedure(sproc.get());
  }
  return smf_procedure_code::ERROR;
}

//------------------------------------------------------------------------------
smf_procedure_code
session_network_triggered_service_request_procedure::handle_itti_msg(
    itti_n4_session_modification_response& resp,
    std::shared_ptr<smf::smf_context> sc) {
  pfcp::cause_t cause = {};
  resp.pfcp_ies.get(cause);

  Logger::smf_app().info(
      "Paging: received the uplink N4 Session Modification Response for "
      "SEID " SEID_FMT ", cause %d",
      sps->up_fseid.seid, cause.cause_value);

  if (cause.cause_value != CAUSE_VALUE_REQUEST_ACCEPTED) {
    Logger::smf_app().error(
        "Paging: the UPF refused the uplink N4 modification of "
        "SEID " SEID_FMT " (cause %d); abandoning the page",
        sps->seid, cause.cause_value);
    return abandon_page(sc);
  }

  // Harvest the uplink F-TEIDs the UPF allocated into the edges cached by
  // run(): re-taking the graph cursor here would advance the shared DFS state
  // that run() has already consumed.
  associate_fteid_with_created_pdrs(resp.pfcp_ies.created_pdrs, m_dl_edges);

  // Only now does get_qos_flow_context_updated() report a non-zero ul_fteid:
  // it reads edge->fteid
  sps->get_session_handler()->set_qfis_to_be_updated(
      sps->get_session_handler()->get_all_qfis());
  std::vector<qos_flow_context_updated> flows =
      sps->get_session_handler()->get_qos_flows_context_updated();

  // Every flow needs a usable uplink F-TEID, not just the lowest-QFI one the
  // N2 builder reads for the tunnel: the AMF gets a single shot at the
  // container it buffers, so a partial harvest has to refuse the page rather
  // than advertise a dead tunnel.
  if (flows.empty() ||
      std::any_of(flows.begin(), flows.end(), [](const auto& flow) {
        return flow.ul_fteid.teid == 0;
      })) {
    Logger::smf_app().error(
        "Paging: SEID " SEID_FMT
        " has %zu QoS flow(s) and at least one without an uplink F-TEID; "
        "abandoning the page",
        sps->seid, flows.size());
    return abandon_page(sc);
  }

  // Populate the N1N2 message transfer content
  pdu_session_report_response session_report_msg = {};
  session_report_msg.set_supi(sc->get_supi());
  // Without this the JSON carries PDU session ID 0 and the AMF cannot route
  // the transfer
  session_report_msg.set_pdu_session_id(
      static_cast<pdu_session_id_t>(sps->get_pdu_session_id()));
  session_report_msg.set_snssai(sps->get_snssai());
  session_report_msg.set_dnn(sps->get_dnn());
  session_report_msg.set_pdu_session_type(
      sps->get_pdu_session_type().pdu_session_type);
  session_report_msg.set_amf_url(
      sps->get_amf_addr() +
      oai::smf::api::smf_sbi_helper::
          get_amf_comm_ue_context_n1_n2_message_base_uri(sc->get_supi()));
  // The SMF-local SEID, not up_fseid.seid: it is the key of
  // seid_2_smf_context, which is how the AMF's answer finds this session again
  session_report_msg.set_seid(sps->seid);
  session_report_msg.set_trxn_id(this->trxn_id);
  for (const auto& flow : flows) {
    session_report_msg.add_qos_flow_context_updated(flow);
  }

  // Build the N2 container from every flow
  std::string n2_sm_info     = {};
  std::string n2_sm_info_hex = {};
  if (!smf_n2::get_instance()
           .create_n2_pdu_session_resource_setup_request_transfer(
               session_report_msg, n2_sm_info_type_e::PDU_RES_SETUP_REQ,
               n2_sm_info)) {
    Logger::smf_app().error(
        "Paging: could not build the N2 container; abandoning the page for "
        "SEID " SEID_FMT,
        sps->seid);
    return abandon_page(sc);
  }
  oai::utils::conv::convert_string_2_hex(n2_sm_info, n2_sm_info_hex);
  session_report_msg.set_n2_sm_information(n2_sm_info_hex);

  // The JSON part. No n1MessageContainer: there is no N1 message to carry.
  const qos_flow_context_updated& first_flow = *flows.begin();
  nlohmann::json json_data                   = {};
  json_data["pduSessionId"] = session_report_msg.get_pdu_session_id();
  json_data["n2InfoContainer"]["n2InformationClass"] =
      oai::utils::N1N2_MESSAGE_CLASS;
  json_data["n2InfoContainer"]["smInfo"]["pduSessionId"] =
      session_report_msg.get_pdu_session_id();
  // N2InfoContent (section 6.1.6.2.27@3GPP TS 29.518)
  json_data["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapIeType"] =
      "PDU_RES_SETUP_REQ";  // NGAP message type
  json_data["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapData"]
           ["contentId"] = oai::utils::N2_SM_CONTENT_ID;  // NGAP part
  json_data["n2InfoContainer"]["smInfo"]["sNssai"]["sst"] =
      session_report_msg.get_snssai().sst;
  json_data["n2InfoContainer"]["smInfo"]["sNssai"]["sd"] =
      session_report_msg.get_snssai().sd;
  // Assign the generated model and let its to_json() emit priorityLevel,
  // preemptCap and preemptVuln rather than hand-mapping them
  json_data["arp"] = first_flow.qos_profile.getArp();
  json_data["5qi"] = first_flow.qos_profile.getR5qi();
  // The AMF gates its paging path on this field being present: without it it
  // answers N1_N2_TRANSFER_INITIATED and pushes the N2 at a UE that has no
  // RAN context
  json_data["ppi"] = smf_cfg->smf()->get_paging().paging_policy_indicator();
  // The AMF reports a failed page on this URI (TS 29.518 §5.2.2.3.2)
  json_data["n1n2FailureTxfNotifURI"] =
      oai::smf::api::smf_sbi_helper::get_n1n2_failure_notification_uri(
          sps->seid, this->trxn_id);
  session_report_msg.set_json_data(json_data);

  // upCnxState and the paging stage move in one locked transition, and before
  // the POST: afterwards a UE-triggered service request on the HTTP/2 thread
  // would still read DEACTIVATED and emit a second PDU_RES_SETUP_REQ. Moving
  // to ACTIVATING here is a local choice, not a 3GPP rule - the setup response
  // carries no upCnxState, so the dispatcher keys on the stored state.
  if (!sps->commit_paging_activating()) {
    // commit_paging_activating() logs the rejected stage under the lock that
    // made the decision; re-reading it here would print a stale value
    Logger::smf_app().error(
        "Paging: SEID " SEID_FMT
        " could not move to ACTIVATING; abandoning the page",
        sps->seid);
    return abandon_page(sc);
  }

  // Bound the wait for the N2 response: an AMF that cannot reach the UE need
  // not send the N1N2 transfer failure notification, and nothing else would
  // take the session out of ACTIVATING. Armed before the POST, so that a page
  // without a guard is abandoned before the AMF is involved; if the stage has
  // already been closed, the timer is dropped.
  const timer_id_t guard = itti_inst->timer_setup(
      PAGING_N2_WAIT_GUARD_SECONDS, 0, TASK_SMF_APP,
      TASK_SMF_APP_TIMEOUT_PAGING_N2_WAIT, sps->seid);
  if (guard == ITTI_INVALID_TIMER_ID) {
    Logger::smf_app().error(
        "Paging: could not arm the N2 response guard timer of SEID " SEID_FMT
        "; abandoning the page",
        sps->seid);
    return abandon_page(sc);
  }
  if (!sps->set_paging_n2_wait_timer(guard, this->trxn_id)) {
    itti_inst->timer_remove(guard);
  }

  // POST the N1N2 message transfer; smf_sbi assembles the multipart body with
  // the JSON part first and the N2 part as raw application/vnd.3gpp.ngap
  // bytes.
  std::shared_ptr<itti_sbi_session_report_request> itti_sbi_report =
      std::make_shared<itti_sbi_session_report_request>(
          TASK_SMF_APP, TASK_SMF_SBI);
  itti_sbi_report->res = session_report_msg;

  Logger::smf_app().info(
      "Sending ITTI message %s to task TASK_SMF_SBI",
      itti_sbi_report->get_msg_name());
  if (RETURNok != itti_inst->send_msg(itti_sbi_report)) {
    Logger::smf_app().error(
        "Could not send ITTI message %s to task TASK_SMF_SBI",
        itti_sbi_report->get_msg_name());
    return abandon_page(sc);
  }

  // Never CONTINUE: only OK or ERROR makes the dispatcher unregister this
  // procedure and decrement the N4 in-flight count
  return smf_procedure_code::OK;
}

//------------------------------------------------------------------------------
smf_procedure_code session_paging_rearm_procedure::run() {
  std::shared_ptr<upf_graph> graph =
      sps->get_session_handler()->get_session_graph();
  // The old IDs are zero when the old rule is already gone from the UPF:
  // then the new rule is only created
  sps->get_session_handler()->get_paging_rule_ids(m_old_pdr_id, m_old_far_id);
  if (!graph || !sps->ipv4) {
    return smf_procedure_code::ERROR;
  }

  // The N6 edges give the UPF, the precedence and the network instance, as on
  // AN release
  std::vector<std::shared_ptr<qos_upf_edge>> dl_edges = {};
  std::vector<std::shared_ptr<qos_upf_edge>> ul_edges = {};
  std::shared_ptr<pfcp_association> upf               = {};
  graph->start_asynch_dfs_procedure(false);
  if (get_next_upf(dl_edges, ul_edges, upf) != smf_procedure_code::CONTINUE ||
      ul_edges.empty()) {
    return smf_procedure_code::ERROR;
  }

  m_new_far_id = sps->get_session_handler()->generate_far_id();
  m_new_pdr_id = sps->get_session_handler()->generate_pdr_id();
  if (m_new_far_id.far_id == 0 || m_new_pdr_id.rule_id == 0) {
    sps->get_session_handler()->release_pdr_id(m_new_pdr_id);
    sps->get_session_handler()->release_far_id(m_new_far_id);
    return smf_procedure_code::ERROR;
  }

  auto n4_triggered = std::make_shared<itti_n4_session_modification_request>(
      TASK_SMF_APP, TASK_SMF_N4);
  n4_triggered->seid    = sps->up_fseid.seid;
  n4_triggered->trxn_id = this->trxn_id;
  n4_triggered->r_endpoint =
      endpoint(upf->node_id.u1.ipv4_address, pfcp::default_port);

  // The UPF applies the Removes before the Creates
  if (m_old_pdr_id.rule_id != 0) {
    pfcp::remove_pdr remove_pdr = {};
    remove_pdr.set(m_old_pdr_id);
    n4_triggered->pfcp_ies.set(remove_pdr);
  }
  if (m_old_far_id.far_id != 0) {
    pfcp::remove_far remove_far = {};
    remove_far.set(m_old_far_id);
    n4_triggered->pfcp_ies.set(remove_far);
  }
  n4_triggered->pfcp_ies.set(paging::make_paging_create_far(m_new_far_id));
  n4_triggered->pfcp_ies.set(paging::make_paging_create_pdr(
      m_new_pdr_id, m_new_far_id, ul_edges[0]->precedence, sps->ipv4_address,
      ul_edges[0]->nw_instance));

  Logger::smf_app().info(
      "Paging: replacing the paging rule of SEID " SEID_FMT
      " (PDR %u / FAR %u -> PDR %u / FAR %u)",
      sps->seid, m_old_pdr_id.rule_id, m_old_far_id.far_id,
      m_new_pdr_id.rule_id, m_new_far_id.far_id);
  if (RETURNok != itti_inst->send_msg(n4_triggered)) {
    sps->get_session_handler()->release_pdr_id(m_new_pdr_id);
    sps->get_session_handler()->release_far_id(m_new_far_id);
    return smf_procedure_code::ERROR;
  }
  return smf_procedure_code::CONTINUE;
}

//------------------------------------------------------------------------------
smf_procedure_code session_paging_rearm_procedure::handle_itti_msg(
    itti_n4_session_modification_response& resp,
    std::shared_ptr<smf::smf_context> sc) {
  pfcp::cause_t cause = {};
  resp.pfcp_ies.get(cause);
  if (cause.cause_value != CAUSE_VALUE_REQUEST_ACCEPTED) {
    // The new IDs are not released: the UPF may hold some of the rules
    Logger::smf_app().error(
        "Paging: the UPF refused to replace the paging rule of SEID " SEID_FMT
        " (cause %d); the session may not page again until it is released",
        sps->seid, cause.cause_value);
    return smf_procedure_code::OK;
  }
  if (m_old_pdr_id.rule_id != 0)
    sps->get_session_handler()->release_pdr_id(m_old_pdr_id);
  if (m_old_far_id.far_id != 0)
    sps->get_session_handler()->release_far_id(m_old_far_id);
  sps->get_session_handler()->set_paging_rule_ids(m_new_pdr_id, m_new_far_id);
  sps->set_paging_armed(true);
  Logger::smf_app().info(
      "Paging: SEID " SEID_FMT " re-armed (PDR %u / FAR %u)", sps->seid,
      m_new_pdr_id.rule_id, m_new_far_id.far_id);
  return smf_procedure_code::OK;
}
