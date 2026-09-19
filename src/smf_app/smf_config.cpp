/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "smf_config.hpp"
#include <regex>
#include <set>

#include <iostream>

#include <arpa/inet.h>

#include "common_defs.h"
#include "if.hpp"
#include "logger.hpp"
#include "fqdn.hpp"
#include "smf_config_types.hpp"

using namespace oai::app::smf;
using namespace oai::config::smf;
using namespace oai::config;
using namespace oai::_3gpp::model;
using namespace oai::utils;

smf_config::smf_config(
    const std::string& configPath, bool logStdout, bool logRotFile)
    : config(configPath, oai::config::SMF_CONFIG_NAME, logStdout, logRotFile),
      n4(),
      sbi(),
      itti() {
  roaming_config_path  = configPath;
  m_used_config_values = {LOG_LEVEL_CONFIG_NAME, REGISTER_NF_CONFIG_NAME,
                          NF_LIST_CONFIG_NAME,   SMF_CONFIG_NAME,
                          DNNS_CONFIG_NAME,      NF_CONFIG_HTTP_NAME,
                          NF_CONFIG_TLS_NAME};

  m_used_sbi_values = {
      SMF_CONFIG_NAME, PCF_CONFIG_NAME, NRF_CONFIG_NAME, AMF_CONFIG_NAME,
      UDM_CONFIG_NAME};

  // Define default values in YAML
  auto smf = std::make_shared<smf_config_type>(
      "smf", "oai-smf", sbi_interface("sbi", "oai-smf", 80, "v1", "eth0"),
      local_interface("n4", "oai-smf", 8805, "eth0"));
  add_nf("smf", smf);

  auto amf = std::make_shared<nf>(
      "amf", "oai-amf", sbi_interface("sbi", "oai-amf", 80, "v1", ""));
  add_nf("amf", amf);

  auto udm = std::make_shared<nf>(
      "udm", "oai-udm", sbi_interface("sbi", "oai-udm", 80, "v1", ""));
  add_nf("udm", udm);

  auto pcf = std::make_shared<nf>(
      "pcf", "oai-pcf", sbi_interface("sbi", "oai-pcf", 80, "v1", ""));
  add_nf("pcf", pcf);

  auto nrf = std::make_shared<nf>(
      "nrf", "oai-nrf", sbi_interface("sbi", "oai-nrf", 80, "v1", ""));
  add_nf("nrf", nrf);

  // DNN default values
  dnn_config dnn("default", "IPV4", "12.1.1.0/24", "");
  m_dnns.push_back(dnn);

  // Local subscription default values
  subscription_info_config info(
      "default", 1, DEFAULT_QOS, DEFAULT_S_AMBR, DEFAULT_SNSSAI);
  smf->get_subscription_info().push_back(info);

  // SMF profile default values
  oai::_3gpp::model::SmfInfo smf_info;
  oai::_3gpp::model::SnssaiSmfInfoItem info_item;
  oai::_3gpp::model::DnnSmfInfoItem dnn_item;
  dnn_item.setDnn(DEFAULT_DNN);
  info_item.setSNssai(DEFAULT_SNSSAI);
  info_item.setDnnSmfInfoList(std::vector{dnn_item});
  smf_info.setSNssaiSmfInfoList(std::vector{info_item});
  smf->m_smf_info = smf_info;
}

//------------------------------------------------------------------------------
int smf_config::get_pfcp_node_id(pfcp::node_id_t& node_id) {
  oai::config::local_interface _n4 = smf()->get_n4();
  // if we give a FQDN here, the IP address will be empty

  std::regex re_ipv4(IPV4_ADDRESS_VALIDATOR_REGEX);
  std::regex re_ipv6(IPV6_ADDRESS_VALIDATOR_REGEX);
  std::regex re_host(HOSTNAME_VALIDATOR_REGEX);
  if (std::regex_match(local().get_host(), re_ipv4)) {
    node_id.node_id_type    = pfcp::NODE_ID_TYPE_IPV4_ADDRESS;
    node_id.u1.ipv4_address = _n4.get_addr4();
    return RETURNok;
  } else if (std::regex_match(local().get_host(), re_host)) {
    node_id.node_id_type = pfcp::NODE_ID_TYPE_FQDN;
    node_id.fqdn         = local().get_host();
    return RETURNok;
  } else if (std::regex_match(local().get_host(), re_ipv6)) {
    node_id.node_id_type    = pfcp::NODE_ID_TYPE_IPV6_ADDRESS;
    node_id.u1.ipv6_address = _n4.get_addr6();
    return RETURNok;
  }
  return RETURNerror;
}

int smf_config::get_pfcp_fseid(pfcp::fseid_t& fseid) {
  oai::config::local_interface _n4 = smf()->get_n4();
  if (_n4.get_addr4().s_addr) {
    fseid.v4           = 1;
    fseid.ipv4_address = _n4.get_addr4();
    return RETURNok;
  }
  if (!IN6_IS_ADDR_UNSPECIFIED(&_n4.get_addr6())) {
    fseid.v6           = 1;
    fseid.ipv6_address = _n4.get_addr6();
    return RETURNok;
  }
  return RETURNerror;
}

//------------------------------------------------------------------------------
bool smf_config::is_dotted_dnn_handled(
    const std::string& dnn, const pdu_session_type_t& pdn_session_type) {
  Logger::smf_app().debug("Requested DNN: %s", dnn.c_str());

  for (const auto& it : dnns) {
    Logger::smf_app().debug(
        "DNN label: %s, dnn: %s", it.second.dnn_label.c_str(),
        it.second.dnn.c_str());
    if (dnn == it.second.dnn) {
      Logger::smf_app().debug("DNN matched!");
      Logger::smf_app().debug(
          "PDU Session Type %d, PDN Type %d", pdn_session_type.pdu_session_type,
          it.second.pdu_session_type.pdu_session_type);
      // An IPv4v6 DNN also serves IPv4 requests, and an IPv4v6 request on an
      // IPv4 DNN gets IPv4 (TS 23.501 5.8.2.2.1)
      const auto requested  = pdn_session_type.pdu_session_type;
      const auto configured = it.second.pdu_session_type.pdu_session_type;
      if ((requested == configured) ||
          ((requested == PDU_SESSION_TYPE_E_IPV4) &&
           (configured == PDU_SESSION_TYPE_E_IPV4V6)) ||
          ((requested == PDU_SESSION_TYPE_E_IPV4V6) &&
           (configured == PDU_SESSION_TYPE_E_IPV4))) {
        return true;
      }
    }
  }

  return false;
}

//------------------------------------------------------------------------------
std::string smf_config::get_default_dnn() {
  // TODO: Get default DNN from UDM, otherwise from the configuration file
  for (const auto& it : dnns) {
    Logger::smf_app().debug("Default DNN: %s", it.second.dnn.c_str());
    return it.second.dnn;
  }
  return "default";  // default DNN
}

//------------------------------------------------------------------------------
void smf_config::to_smf_config() {
  log_level    = spdlog::level::from_str(config::log_level());
  auto smf_cfg = smf();

  use_local_subscription_info =
      smf_cfg->get_smf_support_features().use_local_subscription_info();
  use_local_pcc_rules =
      smf_cfg->get_smf_support_features().use_local_pcc_rules();

  // TODO discover PCF is not implemented
  discover_pcf = false;

  local_interface _n4 = smf()->get_n4();

  n4.port    = _n4.get_port();
  n4.addr4   = _n4.get_addr4();
  n4.addr6   = _n4.get_addr6();
  n4.if_name = _n4.get_if_name();
  n4.mtu     = _n4.get_mtu();

  // TODO these values are not configurable anymore
  sbi.thread_rd_sched_params.sched_priority   = 90;
  itti.itti_timer_sched_params.sched_priority = 85;
  itti.n4_sched_params.sched_priority         = 84;
  itti.smf_app_sched_params.sched_priority    = 84;
  itti.async_cmd_sched_params.sched_priority  = 84;
  n4.thread_rd_sched_params.sched_priority    = 90;

  force_push_pco = true;

  sbi.port        = smf_cfg->get_sbi().get_port();
  sbi.addr4       = smf_cfg->get_sbi().get_addr4();
  sbi.addr6       = smf_cfg->get_sbi().get_addr6();
  sbi.if_name     = smf_cfg->get_sbi().get_if_name();
  sbi_http2_port  = smf_cfg->get_sbi().get_port();
  sbi_api_version = smf_cfg->get_sbi().get_api_version();
  http_version    = get_http_version();

  // DNNs
  for (const auto& cfg_dnn : get_dnns()) {
    dnn_t dnn;
    dnn.pdu_session_type  = cfg_dnn.get_pdu_session_type();
    dnn.dnn               = cfg_dnn.get_dnn();
    dnn.ue_pool_range_low = cfg_dnn.get_ipv4_pool_start();
    // we need to add one IP as it is reserved for the GW
    dnn.ue_pool_range_low.s_addr += be32toh(1);
    dnn.ue_pool_range_high = cfg_dnn.get_ipv4_pool_end();

    if (dnn.pdu_session_type == pdu_session_type_e::PDU_SESSION_TYPE_E_IPV4 ||
        dnn.pdu_session_type == pdu_session_type_e::PDU_SESSION_TYPE_E_IPV4V6) {
      logger::logger_registry::get_logger(LOGGER_NAME)
          .debug(
              "DNN %s: -- First UE IPv4: %s -- Last UE IPv4: %s", dnn.dnn,
              conv::toString(dnn.ue_pool_range_low),
              conv::toString(dnn.ue_pool_range_high));
    } else {
      logger::logger_registry::get_logger(LOGGER_NAME)
          .debug(
              "DNN %s: -- PDU Session Type: %s", dnn.dnn,
              dnn.pdu_session_type.to_string());
    }

    dnn.paa_pool6_prefix     = cfg_dnn.get_ipv6_prefix();
    dnn.paa_pool6_prefix_len = cfg_dnn.get_ipv6_prefix_length();
    if (dnns.count(dnn.dnn)) {
      logger::logger_registry::get_logger(LOGGER_NAME)
          .warn(
              "DNN %s is configured more than once, only its last entry is "
              "used",
              dnn.dnn);
    }
    dnns[dnn.dnn] = dnn;
  }
}

//------------------------------------------------------------------------------
bool smf_config::init() {
  bool success = config::init();
  // we update DNS settings per DNN if user did not set it
  for (auto& dnn : m_dnns) {
    if (!dnn.get_ue_dns().is_set()) {
      dnn.set_ue_dns(smf()->get_ue_dns());
    }
  }

  // if there is an error here, we print the configuration before throwing
  try {
    to_smf_config();
  } catch (std::exception&) {
    display();
    throw;
  }

  const auto yaml = YAML::LoadFile(roaming_config_path);
  auto read_plmns = [](const YAML::Node& entries, std::vector<plmn_t>& out) {
    if (!entries) return;
    if (!entries.IsSequence())
      throw std::invalid_argument("PLMN list must be a sequence");
    for (const auto& entry : entries) {
      plmn_t plmn;
      plmn.mcc = entry["mcc"].as<std::string>();
      plmn.mnc = entry["mnc"].as<std::string>();
      if (!std::regex_match(plmn.mcc, std::regex("[0-9]{3}")) ||
          !std::regex_match(plmn.mnc, std::regex("[0-9]{2,3}")))
        throw std::invalid_argument("Invalid configured PLMN identity");
      out.push_back(plmn);
    }
  };
  local_plmns.clear();
  roaming_partners.clear();
  if (yaml["nrf"]) read_plmns(yaml["nrf"]["plmn_list"], local_plmns);
  const auto roaming = yaml["enable_roaming"];
  roaming_enabled =
      roaming && roaming["general"] && roaming["general"].as<bool>();
  if (roaming_enabled) {
    read_plmns(roaming["roaming_partners"], roaming_partners);
    const auto sepp   = yaml["nfs"]["sepp"];
    const auto host   = sepp["host"].as<std::string>();
    const auto scheme = sepp["sbi"]["scheme"] ?
                            sepp["sbi"]["scheme"].as<std::string>() :
                            "http";
    const auto port   = sepp["sbi"]["port"].as<unsigned>();
    if (!std::regex_match(host, std::regex("[A-Za-z0-9.-]+")) ||
        (scheme != "http" && scheme != "https") || port == 0 || port > 65535 ||
        local_plmns.empty())
      throw std::invalid_argument(
          "Roaming requires local PLMNs and a valid local SEPP endpoint");
    local_sepp_root = scheme + "://" + host + ":" + std::to_string(port);
    if (use_local_subscription_info)
      throw std::invalid_argument(
          "Roaming requires home UDM subscription retrieval");
  }
  return success;
}

//------------------------------------------------------------------------------
std::shared_ptr<smf_config_type> smf_config::smf() const {
  return std::dynamic_pointer_cast<smf_config_type>(get_local());
}

//------------------------------------------------------------------------------
void smf_config::update_used_nfs() {
  config::update_used_nfs();
  if (config::register_nrf()) {
    if (!smf()->get_smf_support_features().use_local_pcc_rules()) {
      logger::logger_registry::get_logger(LOGGER_NAME)
          .warn("PCF NRF discovery not supported. Using the provided values");
      get_nf(PCF_CONFIG_NAME)->set_config();
    }
    // When NRF discovery is used, we disable the local UPF INFO
    for (auto& upf : smf()->m_upfs) {
      upf.enable_upf_info(false);
    }
  }
  if (!smf()->get_smf_support_features().use_local_subscription_info()) {
    // here we remove the local subscription info
    smf()->get_subscription_info().clear();
    logger::logger_registry::get_logger(LOGGER_NAME)
        .warn("UDM NRF discovery not supported. Using the provided values");
    get_nf(UDM_CONFIG_NAME)->set_config();
    // TODO check if DNN from configuration is still used
  } else {
    get_nf(UDM_CONFIG_NAME)->unset_config();
  }
  if (smf()->get_smf_support_features().use_local_pcc_rules()) {
    get_nf(PCF_CONFIG_NAME)->unset_config();
  }
}

//------------------------------------------------------------------------------
void smf_config::to_json(nlohmann::json& json_data) {
  auto smf_cfg = smf();
  json_data    = smf()->to_json();
  config::to_json(json_data);
}

//------------------------------------------------------------------------------
bool smf_config::from_json(nlohmann::json& json_data) {
  auto smf_cfg = smf();
  try {
    // TODO: before enabling this, should check which configuration parameters
    // can be updated
    // smf()->from_json(json_data);
    // config::from_json(json_data);
    Logger::smf_app().warn("This feature is not ready to be enabled yet!");
  } catch (nlohmann::detail::exception& e) {
    Logger::smf_app().error(
        "Exception when getting SMF configuration from JSON %s", e.what());
    return false;
  } catch (std::exception& e) {
    Logger::smf_app().error(
        "Exception when getting SMF configuration from JSON %s", e.what());
    return false;
  }
  return false;  // TODO
}

//------------------------------------------------------------------------------
const ue_dns& smf_config::get_dns_from_dnn(const std::string& dnn) {
  for (const auto& dnn_cfg : get_dnns()) {
    if (dnn_cfg.get_dnn() == dnn) {
      return dnn_cfg.get_ue_dns();
    }
  }
  return smf()->get_ue_dns();
}

// Resolve MNC width only from operator-configured PLMN identities (PLMN
// identifier, 3GPP TS 23.003 clause 12.1). Ambiguous two/three-digit prefixes
// and unknown networks fail closed, never guess.
bool smf_config::resolve_home_plmn(
    const std::string& supi, plmn_t& home) const {
  if (!std::regex_match(supi, std::regex("imsi-[0-9]{5,15}"))) return false;
  const auto imsi = supi.substr(5);
  std::set<std::pair<std::string, std::string>> matches;
  for (const auto* list : {&local_plmns, &roaming_partners})
    for (const auto& p : *list)
      if (imsi.rfind(p.mcc + p.mnc, 0) == 0) matches.emplace(p.mcc, p.mnc);
  if (matches.size() != 1) return false;
  home.mcc = matches.begin()->first;
  home.mnc = matches.begin()->second;
  return true;
}
