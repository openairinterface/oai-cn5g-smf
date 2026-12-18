/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef ITTI_MSG_SBI_HPP_INCLUDED_
#define ITTI_MSG_SBI_HPP_INCLUDED_

#include <nlohmann/json.hpp>

#include "NotificationData.h"
#include "PatchItem.h"
#include "itti_msg.hpp"
#include "pistache/http.h"
#include "smf_msg.hpp"
#include "smf_policy_manager.hpp"
#include "smf_profile.hpp"

using namespace oai::_3gpp::model;

class itti_sbi_msg : public itti_msg {
 public:
  itti_sbi_msg(
      const itti_msg_type_t msg_type, const task_id_t orig,
      const task_id_t dest)
      : itti_msg(msg_type, orig, dest) {}
  itti_sbi_msg(const itti_sbi_msg& i) : itti_msg(i) {}
  itti_sbi_msg(
      const itti_sbi_msg& i, const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(i) {
    origin      = orig;
    destination = dest;
  }
};

//-----------------------------------------------------------------------------
class itti_sbi_create_sm_context_request : public itti_sbi_msg {
 public:
  itti_sbi_create_sm_context_request(
      const task_id_t orig, const task_id_t dest, uint32_t promise_id)
      : itti_sbi_msg(N11_SESSION_CREATE_SM_CONTEXT_REQUEST, orig, dest),
        pid(promise_id),
        req(),
        scid(),
        http_version(1) {}
  itti_sbi_create_sm_context_request(
      const itti_sbi_create_sm_context_request& i)
      : itti_sbi_msg(i), pid(), req(i.req), scid(), http_version(1) {}
  itti_sbi_create_sm_context_request(
      const itti_sbi_create_sm_context_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        pid(i.pid),
        req(i.req),
        scid(i.scid),
        http_version(i.http_version) {}
  const char* get_msg_name() {
    return "N11_SESSION_CREATE_SM_CONTEXT_REQUEST";
  };
  void set_scid(scid_t id) { scid = id; };
  oai::app::smf::pdu_session_create_sm_context_request req;
  scid_t scid;   // SM Context ID
  uint32_t pid;  // Promise Id
  uint8_t http_version;
};

//-----------------------------------------------------------------------------
class itti_sbi_create_sm_context_response : public itti_sbi_msg {
 public:
  itti_sbi_create_sm_context_response(
      const task_id_t orig, const task_id_t dest, uint32_t promise_id)
      : itti_sbi_msg(N11_SESSION_CREATE_SM_CONTEXT_RESPONSE, orig, dest),
        pid(promise_id),
        scid(0),
        http_version() {}
  itti_sbi_create_sm_context_response(
      const itti_sbi_create_sm_context_response& i)
      : itti_sbi_msg(i),
        pid(i.pid),
        res(i.res),
        scid(i.scid),
        http_version(i.http_version) {}
  itti_sbi_create_sm_context_response(
      const itti_sbi_create_sm_context_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        pid(i.pid),
        res(i.res),
        scid(i.scid),
        http_version(i.http_version) {}
  const char* get_msg_name() {
    return "N11_SESSION_CREATE_SM_CONTEXT_RESPONSE";
  };
  void set_scid(scid_t id) { scid = id; };

  oai::app::smf::pdu_session_create_sm_context_response res;
  scid_t scid;           // SM Context ID
  uint32_t pid;          // Promise Id
  uint8_t http_version;  // HTTP version
};

//-----------------------------------------------------------------------------
class itti_sbi_update_sm_context_request : public itti_sbi_msg {
 public:
  itti_sbi_update_sm_context_request(
      const task_id_t orig, const task_id_t dest, uint32_t promise_id)
      : itti_sbi_msg(N11_SESSION_UPDATE_SM_CONTEXT_REQUEST, orig, dest),
        pid(promise_id),
        scid(),
        req(),
        http_version(),
        session_procedure_type(
            session_management_procedures_type_e::PROCEDURE_TYPE_UNKNOWN) {}
  itti_sbi_update_sm_context_request(
      const task_id_t orig, const task_id_t dest, int32_t promise_id,
      const std::string id)
      : itti_sbi_msg(N11_SESSION_UPDATE_SM_CONTEXT_REQUEST, orig, dest),
        req(),
        pid(promise_id),
        scid(id),
        http_version(),
        session_procedure_type(
            session_management_procedures_type_e::PROCEDURE_TYPE_UNKNOWN) {}
  itti_sbi_update_sm_context_request(
      const itti_sbi_update_sm_context_request& i)
      : itti_sbi_msg(i),
        req(i.req),
        pid(i.pid),
        scid(i.scid),
        http_version(i.http_version),
        session_procedure_type(i.session_procedure_type),
        pcf_policy_delta(i.pcf_policy_delta) {}

  const char* get_msg_name() {
    return "N11_SESSION_UPDATE_SM_CONTEXT_REQUEST";
  };
  oai::app::smf::pdu_session_update_sm_context_request req;
  uint32_t pid;
  std::string scid;  // SM Context ID
  uint8_t http_version;
  session_management_procedures_type_e session_procedure_type;

  // Policy delta computed in smf_context for PCF-initiated modifications
  // Passed to the procedure for N4 message building
  std::optional<oai::app::smf::smf_policy_delta> pcf_policy_delta;
};

//-----------------------------------------------------------------------------
class itti_sbi_update_sm_context_response : public itti_sbi_msg {
 public:
  itti_sbi_update_sm_context_response(
      const task_id_t orig, const task_id_t dest, uint32_t promise_id)
      : itti_sbi_msg(N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE, orig, dest),
        pid(promise_id),
        res(),
        session_procedure_type() {}
  itti_sbi_update_sm_context_response(
      const itti_sbi_update_sm_context_response& i)
      : itti_sbi_msg(i),
        res(i.res),
        pid(i.pid),
        session_procedure_type(i.session_procedure_type) {}
  itti_sbi_update_sm_context_response(
      const itti_sbi_update_sm_context_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        res(i.res),
        pid(i.pid),
        session_procedure_type(i.session_procedure_type) {}
  const char* get_msg_name() {
    return "N11_SESSION_UPDATE_SM_CONTEXT_RESPONSE";
  };
  oai::app::smf::pdu_session_update_sm_context_response res;
  uint32_t pid;  // promise Id
  session_management_procedures_type_e session_procedure_type;
};

//-----------------------------------------------------------------------------
class itti_sbi_n1n2_message_transfer_response_status : public itti_sbi_msg {
 public:
  itti_sbi_n1n2_message_transfer_response_status(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(
            N11_SESSION_N1N2_MESSAGE_TRANSFER_RESPONSE_STATUS, orig, dest),
        scid(0),
        response_code(0),
        msg_type(0),
        procedure_type(
            session_management_procedures_type_e::PROCEDURE_TYPE_UNKNOWN),
        seid(0),
        trxn_id(0) {}
  itti_sbi_n1n2_message_transfer_response_status(
      const itti_sbi_n1n2_message_transfer_response_status& i)
      : itti_sbi_msg(i),
        scid(i.scid),
        response_code(i.response_code),
        msg_type(i.msg_type),
        procedure_type(i.procedure_type),
        seid(i.seid),
        trxn_id(i.trxn_id) {}
  itti_sbi_n1n2_message_transfer_response_status(
      const itti_sbi_n1n2_message_transfer_response_status& i,
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        scid(i.scid),
        response_code(i.response_code),
        msg_type(i.msg_type),
        procedure_type(i.procedure_type),
        seid(i.seid),
        trxn_id(i.trxn_id) {}
  const char* get_msg_name() {
    return "N11_SESSION_N1N2_MESSAGE_TRANSFER_RESPONSE_STATUS";
  };
  void set_scid(scid_t id) { scid = id; };
  void set_response_code(int16_t code) { response_code = code; };
  void set_cause(std::string c) { cause = c; };
  void set_msg_type(uint8_t type) { msg_type = type; };
  void set_procedure_type(session_management_procedures_type_e type) {
    procedure_type = type;
  };

  void set_seid(const seid_t& s) { seid = s; };

  void set_trxn_id(uint64_t t) { trxn_id = t; };

  scid_t scid;  // SM Context ID
  int16_t response_code;
  std::string cause;
  uint8_t msg_type;
  session_management_procedures_type_e procedure_type;
  seid_t seid;
  uint64_t trxn_id;
};

//-----------------------------------------------------------------------------
// N1N2 transfer failure notification (TS 29.518 §5.2.2.3.2). seid and trxn_id
// come from the callback URI: the body has no SUPI or PDU session ID.
class itti_sbi_n1n2_message_transfer_failure_notification
    : public itti_sbi_msg {
 public:
  itti_sbi_n1n2_message_transfer_failure_notification(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(
            N11_SESSION_N1N2_MESSAGE_TRANSFER_FAILURE_NOTIFICATION, orig, dest),
        seid(0),
        trxn_id(0),
        cause(),
        n1n2_msg_data_uri() {}
  itti_sbi_n1n2_message_transfer_failure_notification(
      const itti_sbi_n1n2_message_transfer_failure_notification& i)
      : itti_sbi_msg(i),
        seid(i.seid),
        trxn_id(i.trxn_id),
        cause(i.cause),
        n1n2_msg_data_uri(i.n1n2_msg_data_uri) {}
  itti_sbi_n1n2_message_transfer_failure_notification(
      const itti_sbi_n1n2_message_transfer_failure_notification& i,
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        seid(i.seid),
        trxn_id(i.trxn_id),
        cause(i.cause),
        n1n2_msg_data_uri(i.n1n2_msg_data_uri) {}
  const char* get_msg_name() {
    return "N11_SESSION_N1N2_MESSAGE_TRANSFER_FAILURE_NOTIFICATION";
  };

  seid_t seid;        // SMF-local SEID of the paged session
  uint64_t trxn_id;   // paging cycle that sent the N1N2 message transfer
  std::string cause;  // e.g. UE_NOT_RESPONDING
  std::string n1n2_msg_data_uri;
};

//-----------------------------------------------------------------------------
class itti_sbi_release_sm_context_request : public itti_sbi_msg {
 public:
  itti_sbi_release_sm_context_request(
      const task_id_t orig, const task_id_t dest, uint32_t promise_id)
      : itti_sbi_msg(N11_SESSION_RELEASE_SM_CONTEXT_REQUEST, orig, dest),
        pid(promise_id),
        http_version(1),
        session_procedure_type(
            session_management_procedures_type_e::PROCEDURE_TYPE_UNKNOWN) {}
  itti_sbi_release_sm_context_request(
      const task_id_t orig, const task_id_t dest, uint32_t promise_id,
      const std::string id)
      : itti_sbi_msg(N11_SESSION_RELEASE_SM_CONTEXT_REQUEST, orig, dest),
        pid(promise_id),
        scid(id),
        http_version(1),
        session_procedure_type(
            session_management_procedures_type_e::PROCEDURE_TYPE_UNKNOWN) {}
  itti_sbi_release_sm_context_request(
      const itti_sbi_release_sm_context_request& i)
      : itti_sbi_msg(i),
        pid(i.pid),
        scid(i.scid),
        req(i.req),
        http_version(i.http_version),
        session_procedure_type(i.session_procedure_type) {}
  itti_sbi_release_sm_context_request(
      const itti_sbi_release_sm_context_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        pid(i.pid),
        scid(i.scid),
        req(i.req),
        http_version(i.http_version),
        session_procedure_type(i.session_procedure_type) {}
  const char* get_msg_name() {
    return "N11_SESSION_RELEASE_SM_CONTEXT_REQUEST";
  };
  oai::app::smf::pdu_session_release_sm_context_request req;
  std::string scid;      // SM Context ID
  uint32_t pid;          // Promise Id
  uint8_t http_version;  // HTTP version
  session_management_procedures_type_e session_procedure_type;
};

//-----------------------------------------------------------------------------
class itti_sbi_release_sm_context_response : public itti_sbi_msg {
 public:
  itti_sbi_release_sm_context_response(
      const task_id_t orig, const task_id_t dest, uint32_t promise_id)
      : itti_sbi_msg(N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE, orig, dest),
        pid(promise_id),
        res() {}
  itti_sbi_release_sm_context_response(
      const itti_sbi_release_sm_context_response& i)
      : itti_sbi_msg(i), res(i.res), pid(i.pid) {}
  itti_sbi_release_sm_context_response(
      const itti_sbi_release_sm_context_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest), res(i.res), pid(i.pid) {}
  const char* get_msg_name() {
    return "N11_SESSION_RELEASE_SM_CONTEXT_RESPONSE";
  };
  oai::app::smf::pdu_session_release_sm_context_response res;
  uint32_t pid;  // Promise Id
};

//-----------------------------------------------------------------------------
class itti_sbi_session_report_request : public itti_sbi_msg {
 public:
  itti_sbi_session_report_request(const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_SESSION_REPORT_RESPONSE, orig, dest),
        res(),
        http_version() {}
  itti_sbi_session_report_request(const itti_sbi_session_report_request& i)
      : itti_sbi_msg(i), res(i.res), http_version(i.http_version) {}
  itti_sbi_session_report_request(
      const itti_sbi_session_report_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest), res(i.res), http_version(i.http_version) {}
  const char* get_msg_name() { return "N11_SESSION_REPORT_RESPONSE"; };
  oai::app::smf::pdu_session_report_response res;
  uint8_t http_version;
};

//-----------------------------------------------------------------------------
class itti_sbi_notify_sm_context_status : public itti_sbi_msg {
 public:
  itti_sbi_notify_sm_context_status(const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_SESSION_NOTIFY_SM_CONTEXT_STATUS, orig, dest),
        scid(0),
        sm_context_status(),
        amf_status_uri() {}

  itti_sbi_notify_sm_context_status(const itti_sbi_notify_sm_context_status& i)
      : itti_sbi_msg(i),
        scid(i.scid),
        sm_context_status(i.sm_context_status),
        amf_status_uri(i.amf_status_uri) {}
  itti_sbi_notify_sm_context_status(
      const itti_sbi_notify_sm_context_status& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        scid(i.scid),
        sm_context_status(i.sm_context_status),
        amf_status_uri(i.amf_status_uri) {}
  const char* get_msg_name() { return "N11_SESSION_NOTIFY_SM_CONTEXT_STATUS"; };
  void set_scid(scid_t id) { scid = id; };
  void set_sm_context_status(std::string status) {
    sm_context_status = status;
  };
  scid_t scid;  // SM Context ID
  std::string sm_context_status;
  std::string amf_status_uri;
};

//-----------------------------------------------------------------------------
class itti_sbi_notify_subscribed_event : public itti_sbi_msg {
 public:
  itti_sbi_notify_subscribed_event(const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_NOTIFY_SUBSCRIBED_EVENT, orig, dest),
        notif_id(),
        http_version() {}

  itti_sbi_notify_subscribed_event(const itti_sbi_notify_subscribed_event& i)
      : itti_sbi_msg(i), notif_id(i.notif_id), http_version(i.http_version) {}
  itti_sbi_notify_subscribed_event(
      const itti_sbi_notify_subscribed_event& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        notif_id(i.notif_id),
        http_version(i.http_version) {}
  const char* get_msg_name() { return "N11_NOTIFY_SUBSCRIBED_EVENT"; };

  std::string notif_id;
  std::vector<oai::app::smf::event_notification> event_notifs;
  uint8_t http_version;
};

//-----------------------------------------------------------------------------
class itti_sbi_register_nf_instance_request : public itti_sbi_msg {
 public:
  itti_sbi_register_nf_instance_request(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_REGISTER_NF_INSTANCE_REQUEST, orig, dest),
        http_version(1) {}
  const char* get_msg_name() { return "N11_REGISTER_NF_INSTANCE_REQUEST"; };

  oai::app::smf::smf_profile profile;
  uint8_t http_version;
};

//-----------------------------------------------------------------------------
class itti_sbi_register_nf_instance_response : public itti_sbi_msg {
 public:
  itti_sbi_register_nf_instance_response(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_REGISTER_NF_INSTANCE_RESPONSE, orig, dest),
        http_version(1) {}
  const char* get_msg_name() { return "N11_REGISTER_NF_INSTANCE_RESPONSE"; };

  oai::app::smf::smf_profile profile;
  uint8_t http_version;
  uint32_t http_response_code;
};

//-----------------------------------------------------------------------------
class itti_sbi_update_nf_instance_request : public itti_sbi_msg {
 public:
  itti_sbi_update_nf_instance_request(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_UPDATE_NF_INSTANCE_REQUEST, orig, dest),
        http_version(1) {}
  const char* get_msg_name() { return "N11_UPDATE_NF_INSTANCE_REQUEST"; };

  std::vector<oai::_3gpp::model::PatchItem> patch_items;
  uint8_t http_version;
  std::string smf_instance_id;
};

//-----------------------------------------------------------------------------
class itti_sbi_update_nf_instance_response : public itti_sbi_msg {
 public:
  itti_sbi_update_nf_instance_response(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_UPDATE_NF_INSTANCE_RESPONSE, orig, dest),
        http_version(1) {}
  const char* get_msg_name() { return "N11_UPDATE_NF_INSTANCE_RESPONSE"; };

  uint8_t http_version;
  std::string smf_instance_id;
  uint32_t http_response_code;
};

//-----------------------------------------------------------------------------
class itti_sbi_deregister_nf_instance : public itti_sbi_msg {
 public:
  itti_sbi_deregister_nf_instance(const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_DEREGISTER_NF_INSTANCE, orig, dest), http_version(1) {}
  const char* get_msg_name() { return "N11_DEREGISTER_NF_INSTANCE"; };

  uint8_t http_version;
  std::string smf_instance_id;
};

//-----------------------------------------------------------------------------
class itti_sbi_subscribe_upf_status_notify : public itti_sbi_msg {
 public:
  itti_sbi_subscribe_upf_status_notify(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_SUBSCRIBE_UPF_STATUS_NOTIFY, orig, dest),
        http_version(1) {}
  const char* get_msg_name() { return "N11_SUBSCRIBE_UPF_STATUS_NOTIFY"; };

  std::string url;
  nlohmann::json json_data;
  uint8_t http_version;
};

//-----------------------------------------------------------------------------
class itti_sbi_subscribe_upf_status_notify_response : public itti_sbi_msg {
 public:
  itti_sbi_subscribe_upf_status_notify_response(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(N11_SUBSCRIBE_UPF_STATUS_NOTIFY_RESPONSE, orig, dest) {}
  const char* get_msg_name() {
    return "N11_SUBSCRIBE_UPF_STATUS_NOTIFY_RESPONSE";
  };

  uint8_t http_response_code;
};

//-----------------------------------------------------------------------------
class itti_sbi_event_exposure_request : public itti_sbi_msg {
 public:
  itti_sbi_event_exposure_request(const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_EVENT_EXPOSURE_REQUEST, orig, dest),
        event_exposure(),
        http_version(1) {}
  itti_sbi_event_exposure_request(const itti_sbi_event_exposure_request& i)
      : itti_sbi_msg(i), event_exposure(i.event_exposure), http_version(1) {}
  itti_sbi_event_exposure_request(
      const itti_sbi_event_exposure_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        event_exposure(i.event_exposure),
        http_version(i.http_version) {}
  const char* get_msg_name() { return "SBI_EVENT_EXPOSURE_REQUEST"; };
  oai::app::smf::event_exposure_msg event_exposure;
  uint8_t http_version;
};

//-----------------------------------------------------------------------------
class itti_sbi_notification_data : public itti_sbi_msg {
 public:
  itti_sbi_notification_data(const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_NOTIFICATION_DATA, orig, dest),
        notification_msg(),
        http_version(1) {}
  itti_sbi_notification_data(const itti_sbi_notification_data& i)
      : itti_sbi_msg(i),
        notification_msg(i.notification_msg),
        http_version(1) {}
  itti_sbi_notification_data(
      const itti_sbi_notification_data& i, const task_id_t orig,
      const task_id_t dest)
      : itti_sbi_msg(i, orig, dest),
        notification_msg(i.notification_msg),
        http_version(i.http_version) {}
  const char* get_msg_name() { return "SBI_NOTIFICATION_DATA"; };
  oai::_3gpp::model::NotificationData notification_msg;
  uint8_t http_version;
};

//-----------------------------------------------------------------------------
class itti_sbi_smf_configuration : public itti_sbi_msg {
 public:
  itti_sbi_smf_configuration(
      const task_id_t orig, const task_id_t dest, uint32_t pid)
      : itti_sbi_msg(SBI_SMF_CONFIGURATION, orig, dest),
        http_version(1),
        promise_id(pid) {}
  const char* get_msg_name() { return "SBI_SMF_CONFIGURATION"; };

  uint8_t http_version;
  uint32_t promise_id;
};

//-----------------------------------------------------------------------------
class itti_sbi_update_smf_configuration : public itti_sbi_msg {
 public:
  itti_sbi_update_smf_configuration(
      const task_id_t orig, const task_id_t dest, uint32_t pid)
      : itti_sbi_msg(SBI_UPDATE_SMF_CONFIGURATION, orig, dest),
        http_version(1),
        promise_id(pid) {}
  const char* get_msg_name() { return "SBI_UPDATE_SMF_CONFIGURATION"; };

  uint8_t http_version;
  uint32_t promise_id;
  nlohmann::json configuration;
};

//-----------------------------------------------------------------------------
class itti_sbi_retrieve_sm_data : public itti_sbi_msg {
 public:
  itti_sbi_retrieve_sm_data(
      const task_id_t orig, const task_id_t dest, uint32_t pid)
      : itti_sbi_msg(SBI_RETRIEVE_SM_DATA, orig, dest),
        promise_id(pid),
        supi(),
        dnn(),
        snssai(),
        plmn() {}

  itti_sbi_retrieve_sm_data(const itti_sbi_retrieve_sm_data& i)
      : itti_sbi_msg(i) {
    promise_id = i.promise_id;
    supi       = i.supi;
    dnn        = i.dnn;
    snssai     = i.snssai;
    plmn       = i.plmn;
  }
  virtual ~itti_sbi_retrieve_sm_data() {};
  const char* get_msg_name() { return "SBI_RETRIEVE_SM_DATA"; };

  uint32_t promise_id;
  std::string supi;
  std::string dnn;
  snssai_t snssai;
  plmn_t plmn;
};

//-----------------------------------------------------------------------------
class itti_sbi_register_with_udm : public itti_sbi_msg {
 public:
  itti_sbi_register_with_udm(
      const task_id_t orig, const task_id_t dest, uint32_t pid)
      : itti_sbi_msg(SBI_REGISTER_WITH_UDM, orig, dest),
        promise_id(pid),
        supi(),
        pdu_session_id(),
        smf_registration() {}

  itti_sbi_register_with_udm(const itti_sbi_register_with_udm& i)
      : itti_sbi_msg(i) {
    promise_id       = i.promise_id;
    supi             = i.supi;
    pdu_session_id   = i.pdu_session_id;
    smf_registration = i.smf_registration;
  }
  virtual ~itti_sbi_register_with_udm() {};
  const char* get_msg_name() { return "SBI_REGISTER_WITH_UDM"; };

  uint32_t promise_id;
  std::string supi;
  pdu_session_id_t pdu_session_id;
  nlohmann::json smf_registration;
};

//-----------------------------------------------------------------------------
class itti_sbi_deregister_with_udm : public itti_sbi_msg {
 public:
  itti_sbi_deregister_with_udm(const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_DEREGISTER_WITH_UDM, orig, dest),
        supi(),
        pdu_session_id() {}

  itti_sbi_deregister_with_udm(const itti_sbi_deregister_with_udm& i)
      : itti_sbi_msg(i) {
    supi           = i.supi;
    pdu_session_id = i.pdu_session_id;
  }
  virtual ~itti_sbi_deregister_with_udm() {};
  const char* get_msg_name() { return "SBI_DEREGISTER_WITH_UDM"; };

  std::string supi;
  pdu_session_id_t pdu_session_id;
};

//-----------------------------------------------------------------------------
class itti_sbi_deregister_with_udm_response : public itti_sbi_msg {
 public:
  itti_sbi_deregister_with_udm_response(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_DEREGISTER_WITH_UDM_RESPONSE, orig, dest),
        supi(),
        pdu_session_id() {}

  itti_sbi_deregister_with_udm_response(
      const itti_sbi_deregister_with_udm_response& i)
      : itti_sbi_msg(i) {
    supi           = i.supi;
    pdu_session_id = i.pdu_session_id;
  }
  virtual ~itti_sbi_deregister_with_udm_response() {};
  const char* get_msg_name() { return "SBI_DEREGISTER_WITH_UDM_RESPONSE"; };

  std::string supi;
  pdu_session_id_t pdu_session_id;
};

//-----------------------------------------------------------------------------
class itti_sbi_subscribe_sdm_subscriptions : public itti_sbi_msg {
 public:
  itti_sbi_subscribe_sdm_subscriptions(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_SUBSCRIBE_SDM_SUBSCRIPTIONS, orig, dest),
        supi(),
        sdm_subscription() {}

  itti_sbi_subscribe_sdm_subscriptions(
      const itti_sbi_subscribe_sdm_subscriptions& i)
      : itti_sbi_msg(i) {
    supi             = i.supi;
    sdm_subscription = i.sdm_subscription;
  }
  virtual ~itti_sbi_subscribe_sdm_subscriptions() {};
  const char* get_msg_name() { return "SBI_SUBSCRIBE_SDM_SUBSCRIPTIONS"; };

  std::string supi;
  nlohmann::json sdm_subscription;
};

//-----------------------------------------------------------------------------
class itti_sbi_subscribe_sdm_subscriptions_response : public itti_sbi_msg {
 public:
  itti_sbi_subscribe_sdm_subscriptions_response(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_SUBSCRIBE_SDM_SUBSCRIPTIONS_RESPONSE, orig, dest),
        supi(),
        response_data() {}

  itti_sbi_subscribe_sdm_subscriptions_response(
      const itti_sbi_subscribe_sdm_subscriptions_response& i)
      : itti_sbi_msg(i) {
    supi          = i.supi;
    response_data = i.response_data;
  }
  virtual ~itti_sbi_subscribe_sdm_subscriptions_response() {};
  const char* get_msg_name() {
    return "SBI_SUBSCRIBE_SDM_SUBSCRIPTIONS_RESPONSE";
  };

  std::string supi;
  nlohmann::json response_data;
};

//-----------------------------------------------------------------------------
class itti_sbi_unsubscribe_sdm_subscriptions : public itti_sbi_msg {
 public:
  itti_sbi_unsubscribe_sdm_subscriptions(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_UNSUBSCRIBE_SDM_SUBSCRIPTIONS, orig, dest),
        supi(),
        subscription_id() {}

  itti_sbi_unsubscribe_sdm_subscriptions(
      const itti_sbi_unsubscribe_sdm_subscriptions& i)
      : itti_sbi_msg(i) {
    supi            = i.supi;
    subscription_id = i.subscription_id;
  }
  virtual ~itti_sbi_unsubscribe_sdm_subscriptions() {};
  const char* get_msg_name() { return "SBI_UNSUBSCRIBE_SDM_SUBSCRIPTIONS"; };

  std::string supi;
  std::string subscription_id;
};

//-----------------------------------------------------------------------------
class itti_sbi_unsubscribe_sdm_subscriptions_response : public itti_sbi_msg {
 public:
  itti_sbi_unsubscribe_sdm_subscriptions_response(
      const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_UNSUBSCRIBE_SDM_SUBSCRIPTIONS_RESPONSE, orig, dest),
        supi(),
        subscription_id() {}

  itti_sbi_unsubscribe_sdm_subscriptions_response(
      const itti_sbi_unsubscribe_sdm_subscriptions_response& i)
      : itti_sbi_msg(i) {
    supi            = i.supi;
    subscription_id = i.subscription_id;
  }
  virtual ~itti_sbi_unsubscribe_sdm_subscriptions_response() {};
  const char* get_msg_name() {
    return "SBI_UNSUBSCRIBE_SDM_SUBSCRIPTIONS_RESPONSE";
  };

  std::string supi;
  std::string subscription_id;
};

//-----------------------------------------------------------------------------
class itti_sbi_discover_upf : public itti_sbi_msg {
 public:
  itti_sbi_discover_upf(const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_DISCOVER_UPF, orig, dest) {
    dnn    = std::nullopt;
    snssai = std::nullopt;
    plmn   = std::nullopt;
  }

  itti_sbi_discover_upf(const itti_sbi_discover_upf& i) : itti_sbi_msg(i) {
    dnn    = i.dnn;
    snssai = i.snssai;
    plmn   = i.plmn;
  }
  virtual ~itti_sbi_discover_upf() {};
  const char* get_msg_name() { return "SBI_DISCOVER_UPF"; };

  std::optional<std::string> dnn;
  std::optional<snssai_t> snssai;
  std::optional<plmn_t> plmn;
};

//-----------------------------------------------------------------------------
class itti_sbi_discover_upf_response : public itti_sbi_msg {
 public:
  itti_sbi_discover_upf_response(const task_id_t orig, const task_id_t dest)
      : itti_sbi_msg(SBI_DISCOVER_UPF_RESPONSE, orig, dest) {}

  itti_sbi_discover_upf_response(const itti_sbi_discover_upf_response& i)
      : itti_sbi_msg(i) {
    response_data = i.response_data;
  }
  virtual ~itti_sbi_discover_upf_response() {};
  const char* get_msg_name() { return "SBI_DISCOVER_UPF_RESPONSE"; };

  nlohmann::json response_data;
};

#endif /* ITTI_MSG_SBI_HPP_INCLUDED_ */
