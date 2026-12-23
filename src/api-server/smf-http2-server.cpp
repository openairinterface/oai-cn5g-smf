/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "smf-http2-server.h"

#include <boost/algorithm/string.hpp>
#include <boost/thread.hpp>
#include <boost/thread/future.hpp>
#include <charconv>
#include <nlohmann/json.hpp>
#include <string>

#include "3gpp_29.500.h"
#include "3gpp_29.502.h"
#include "smf_3gpp_conversions.hpp"
#include "http_client.hpp"
#include "itti_msg_sbi.hpp"
#include "logger.hpp"
#include "mime_parser.hpp"
#include "smf.h"
#include "smf_config.hpp"
#include "smf_msg.hpp"
#include "http_definitions.hpp"
#include "smf_sbi_helper.hpp"

#include <memory>

using namespace nghttp2::asio_http2;
using namespace nghttp2::asio_http2::server;
using namespace oai::_3gpp::model;
using namespace oai::_3gpp::model;
using namespace oai::_3gpp::model;
using namespace oai::utils;
using namespace oai::common::sbi;
using namespace oai::smf::api;

extern std::unique_ptr<oai::config::smf::smf_config> smf_cfg;

//------------------------------------------------------------------------------
void smf_http2_server::start() {
  boost::system::error_code ec;

  boost::asio::ssl::context tls(boost::asio::ssl::context::sslv23);
  bool enable_tls = smf_cfg->enable_tls();

  if (enable_tls) {
    try {
      std::string key_file =
          smf_cfg->get_tls_config().get_cert_key_path() + "/oai_smf.key";
      std::string certificate_file =
          smf_cfg->get_tls_config().get_cert_certificate_path() +
          "/oai_smf.crt";
      tls.use_private_key_file(key_file, boost::asio::ssl::context::pem);
      tls.use_certificate_chain_file(certificate_file);
      configure_tls_context_easy(ec, tls);
    } catch (std::exception& e) {
      Logger::smf_app().error("%s", e.what());
      enable_tls = false;
    }
  }

  Logger::smf_api_server().info("HTTP2 server being started");
  // Create SM Context Request
  server.handle(
      smf_sbi_helper::SmfPduSessionBase() +
          smf_sbi_helper::SmfPduSessionPathSmContexts,
      [&](const request& request, const response& response) {
        request.on_data([&](const uint8_t* data, std::size_t len) {
          if (len > 0) {
            std::string msg((char*) data, len);
            Logger::smf_api_server().debug("");
            Logger::smf_api_server().info(
                "Received a SM context create request from AMF.");
            Logger::smf_api_server().debug(
                "Message content \n %s", msg.c_str());
            // check HTTP method manually
            if (request.method().compare("POST") != 0) {
              // error
              Logger::smf_api_server().debug(
                  "This method (%s) is not supported",
                  request.method().c_str());
              response.write_head(http_status_code::METHOD_NOT_ALLOWED);
              response.end();
              return;
            }

            SmContextMessage smContextMessage       = {};
            SmContextCreateData smContextCreateData = {};

            // simple parser
            mime_parser sp = {};
            if (!sp.parse(msg)) {
              // send reply!!!
              response.write_head(http_status_code::BAD_REQUEST);
              response.end();
              return;
            }

            std::unordered_map<std::string, oai::utils::mime_part> parts = {};
            sp.get_mime_parts(parts);
            uint8_t size = parts.size();
            Logger::smf_api_server().debug("Number of MIME parts %d", size);
            // at least 2 parts for Json data and N1 (+ N2)
            if (size < 2) {
              // send reply!!!
              response.write_head(http_status_code::BAD_REQUEST);
              response.end();
              return;
            }

            // step 2. process the request
            try {
              nlohmann::json::parse(
                  parts[oai::utils::JSON_CONTENT_ID_MIME].body.c_str())
                  .get_to(smContextCreateData);
              smContextMessage.setJsonData(smContextCreateData);

              for (auto it : parts) {
                if (boost::iequals(
                        it.second.content_type,
                        oai::utils::MIME_CONTENT_TYPE_NAS)) {
                  smContextMessage.setBinaryDataN1SmMessage(it.second.body);
                  Logger::smf_api_server().debug("N1 SM message is set");
                }
                if (boost::iequals(
                        it.second.content_type,
                        oai::utils::MIME_CONTENT_TYPE_NGAP)) {
                  smContextMessage.setBinaryDataN2SmInformation(it.second.body);
                  Logger::smf_api_server().debug("N2 SM information is set");
                }
              }

              // process the request
              this->create_sm_contexts_handler(smContextMessage, response);
            } catch (nlohmann::detail::exception& e) {
              Logger::smf_api_server().warn(
                  "Can not parse the json data (error: %s)!", e.what());
              response.write_head(http_status_code::BAD_REQUEST);
              response.end();
              return;
            } catch (std::exception& e) {
              Logger::smf_api_server().warn("Error: %s!", e.what());
              response.write_head(http_status_code::INTERNAL_SERVER_ERROR);
              response.end();
              return;
            }
          }
        });
      });

  // Update SM Context Request
  server.handle(
      smf_sbi_helper::SmfPduSessionBase() +
          smf_sbi_helper::SmfPduSessionPathSmContextsUpdate,
      [&](const request& request, const response& response) {
        request.on_data([&](const uint8_t* data, std::size_t len) {
          if (len > 0) {
            std::string msg((char*) data, len);
            Logger::smf_api_server().debug("");
            Logger::smf_api_server().info(
                "Received a SM context update request from AMF.");
            Logger::smf_api_server().debug(
                "Message content \n %s", msg.c_str());

            // Get the smf reference context and method
            std::vector<std::string> split_result;
            boost::split(
                split_result, request.uri().path, boost::is_any_of("/"));
            if (split_result.size() != 6) {
              Logger::smf_api_server().warn("Requested URL is not implemented");
              response.write_head(http_status_code::NOT_IMPLEMENTED);
              response.end();
              return;
            }

            std::string smf_ref = split_result[split_result.size() - 2];
            std::string method  = split_result[split_result.size() - 1];
            Logger::smf_api_server().info(
                "smf_ref %s, method %s",
                split_result[split_result.size() - 2].c_str(),
                split_result[split_result.size() - 1].c_str());

            if (method.compare("modify") == 0) {  // Update SM Context Request
              Logger::smf_api_server().info(
                  "Handle Update SM Context Request from AMF");

              SmContextUpdateMessage smContextUpdateMessage = {};
              SmContextUpdateData smContextUpdateData       = {};

              // simple parser
              mime_parser sp = {};
              if (!sp.parse(msg)) {
                // send reply!!!
                response.write_head(http_status_code::BAD_REQUEST);
                response.end();
                return;
              }

              std::unordered_map<std::string, oai::utils::mime_part> parts = {};
              sp.get_mime_parts(parts);
              uint8_t size = parts.size();
              Logger::smf_api_server().debug("Number of MIME parts %d", size);

              try {
                if (size > 0) {
                  nlohmann::json::parse(
                      parts[oai::utils::JSON_CONTENT_ID_MIME].body.c_str())
                      .get_to(smContextUpdateData);
                } else {
                  nlohmann::json::parse(msg.c_str())
                      .get_to(smContextUpdateData);
                }
                smContextUpdateMessage.setJsonData(smContextUpdateData);

                for (auto it : parts) {
                  if (boost::iequals(
                          it.second.content_type,
                          oai::utils::MIME_CONTENT_TYPE_NAS)) {
                    smContextUpdateMessage.setBinaryDataN1SmMessage(
                        it.second.body);
                    Logger::smf_api_server().debug("N1 SM message is set");
                  }
                  if (boost::iequals(
                          it.second.content_type,
                          oai::utils::MIME_CONTENT_TYPE_NGAP)) {
                    smContextUpdateMessage.setBinaryDataN2SmInformation(
                        it.second.body);
                    Logger::smf_api_server().debug("N2 SM information is set");
                  }
                }

                this->update_sm_context_handler(
                    smf_ref, smContextUpdateMessage, response);

              } catch (nlohmann::detail::exception& e) {
                Logger::smf_api_server().warn(
                    "Can not parse the json data (error: %s)!", e.what());
                response.write_head(http_status_code::BAD_REQUEST);
                response.end();
                return;
              } catch (std::exception& e) {
                Logger::smf_api_server().warn("Error: %s!", e.what());
                response.write_head(http_status_code::INTERNAL_SERVER_ERROR);
                response.end();
                return;
              }

            } else if (
                method.compare("release") == 0) {  // smContextReleaseMessage
              Logger::smf_api_server().info(
                  "Handle Release SM Context Request from AMF");

              SmContextReleaseMessage smContextReleaseMessage = {};

              // simple parser
              mime_parser sp = {};
              if (!sp.parse(msg)) {
                // send reply!!!
                response.write_head(http_status_code::BAD_REQUEST);
                response.end();
                return;
              }

              std::unordered_map<std::string, oai::utils::mime_part> parts = {};
              sp.get_mime_parts(parts);
              uint8_t size = parts.size();
              Logger::smf_api_server().debug("Number of MIME parts %d", size);

              // Getting the body param
              SmContextReleaseData smContextReleaseData = {};
              try {
                if (size > 0) {
                  nlohmann::json::parse(
                      parts[oai::utils::JSON_CONTENT_ID_MIME].body.c_str())
                      .get_to(smContextReleaseData);
                } else {
                  nlohmann::json::parse(msg.c_str())
                      .get_to(smContextReleaseData);
                }

                smContextReleaseMessage.setJsonData(smContextReleaseData);

                for (auto it : parts) {
                  if (boost::iequals(
                          it.second.content_type,
                          oai::utils::MIME_CONTENT_TYPE_NGAP)) {
                    smContextReleaseMessage.setBinaryDataN2SmInformation(
                        it.second.body);
                    Logger::smf_api_server().debug("N2 SM information is set");
                  }
                }

                this->release_sm_context_handler(
                    smf_ref, smContextReleaseMessage, response);

              } catch (nlohmann::detail::exception& e) {
                Logger::smf_api_server().warn(
                    "Can not parse the json data (error: %s)!", e.what());
                response.write_head(http_status_code::BAD_REQUEST);
                response.end();
                return;
              } catch (std::exception& e) {
                Logger::smf_api_server().warn("Error: %s!", e.what());
                response.write_head(http_status_code::INTERNAL_SERVER_ERROR);
                response.end();
                return;
              }

            } else if (
                method.compare("retrieve") == 0) {  // smContextRetrieveData
              // TODO: retrieve_sm_context_handler

            } else {  // Unknown method
              Logger::smf_api_server().warn("Unknown method");
              response.write_head(http_status_code::METHOD_NOT_ALLOWED);
              response.end();
              return;
            }
          }
        });
      });

  // NFStatusNotify
  server.handle(
      smf_sbi_helper::SmfStatusNotifyBase() +
          smf_sbi_helper::SmfStatusNotifyPathSubscriptions,
      [&](const request& request, const response& response) {
        request.on_data([&](const uint8_t* data, std::size_t len) {
          std::string msg((char*) data, len);
          try {
            if (request.method().compare("POST") == 0 && len > 0) {
              NotificationData notificationData = {};
              nlohmann::json::parse(msg.c_str()).get_to(notificationData);
              this->nf_status_notify_handler(notificationData, response);
            }
          } catch (nlohmann::detail::exception& e) {
            Logger::smf_sbi().warn(
                "Can not parse the json data (error: %s)!", e.what());
            response.write_head(http_status_code::BAD_REQUEST);
            response.end();
            return;
          }
        });
      });

  // SMF Configuration
  server.handle(
      smf_sbi_helper::SmfConfBase() + smf_sbi_helper::SmfConfPathConfiguration,
      [&](const request& request, const response& response) {
        request.on_data([&](const uint8_t* data, std::size_t len) {
          try {
            if (request.method().compare("GET") == 0) {
              this->get_configuration_handler(response);
            }
            if (request.method().compare("PUT") == 0 && len > 0) {
              std::string msg((char*) data, len);
              auto configuration_info = nlohmann::json::parse(msg.c_str());
              this->update_configuration_handler(configuration_info, response);
            }
          } catch (nlohmann::detail::exception& e) {
            Logger::smf_sbi().warn(
                "Can not parse the JSON data (error: %s)!", e.what());
            response.write_head(http_status_code::BAD_REQUEST);
            response.end();
            return;
          }
        });
      });
  // Event Exposure
  //
  // Registered for the collection and for the subtree beneath it, because
  // nghttp2 follows Go's ServeMux rules: a pattern with no trailing slash
  // matches that path only. Without the second registration a DELETE of
  // ".../subscriptions/1" reached no handler and nghttp2 answered its own 404,
  // so a subscriber had no way to unsubscribe over HTTP/2.
  auto event_exposure_handler = [&](const request& request,
                                    const response& response) {
    // on_data is called again with len == 0 once the body has been
    // delivered, so a request that was already answered has to say so --
    // otherwise the fall-through below writes a second response onto a
    // stream that is already finished.
    auto handled = std::make_shared<bool>(false);
    request.on_data([&, handled](const uint8_t* data, std::size_t len) {
      try {
        if (request.method().compare("GET") == 0) {
          // TODO: Get subscriptions
        }
        if (request.method().compare("PUT") == 0 && len > 0) {
          std::string msg((char*) data, len);
          // TODO: Update subscription
        }
        if (request.method().compare("POST") == 0 && len > 0) {
          std::string msg((char*) data, len);
          NsmfEventExposure subsctiptionData = {};
          auto subscription_create_data =
              nlohmann::json::parse(msg.c_str()).get_to(subsctiptionData);
          this->create_event_subscription_handler(
              subscription_create_data, response);
          *handled = true;
          return;
        }
        // len == 0 is the terminating callback. Without that guard a
        // DELETE carrying a body would land here twice and write two
        // responses onto one stream.
        if (request.method().compare("DELETE") == 0 && len == 0) {
          // The id is the last path segment, which only arrives here
          // because of the subtree registration below.
          const std::string& path = request.uri().path;
          this->delete_event_subscription_handler(
              path.substr(path.find_last_of('/') + 1), response);
          *handled = true;
          return;
        }

        // Anything else gets an answer. The GET and PUT branches above are
        // still TODO and wrote no response at all, which does not read as
        // "unimplemented" to a client -- it reads as a hang, until the
        // client's own timeout. 501 is the honest code for a method this
        // server does not implement (RFC 9110 15.6.2).
        if (len == 0 && !*handled) {
          response.write_head(http_status_code::NOT_IMPLEMENTED);
          response.end();
        }
      } catch (nlohmann::detail::exception& e) {
        Logger::smf_sbi().warn(
            "Can not parse the JSON data (error: %s)!", e.what());
        response.write_head(http_status_code::BAD_REQUEST);
        response.end();
        return;
      }
    });
  };

  const std::string event_exposure_path =
      smf_sbi_helper::SmfEventExposureBase() +
      smf_sbi_helper::SmfEventExposurePathSubscriptions;
  server.handle(event_exposure_path, event_exposure_handler);
  server.handle(event_exposure_path + "/", event_exposure_handler);

  // SMF Callback (including SM Policy Notification)
  server.handle(
      smf_sbi_helper::SmfCallbackBase() + "/",
      [&](const request& request, const response& response) {
        request.on_data([&](const uint8_t* data, std::size_t len) {
          if (len > 0) {
            Logger::smf_api_server().debug("Received a callback");
            std::string msg((char*) data, len);
            Logger::smf_api_server().debug(
                "Message content \n %s", msg.c_str());

            // Verify request's method
            if (!boost::iequals(request.method(), "POST")) {
              response.write_head(http_status_code::BAD_REQUEST);
              response.end();
              return;
            }

            std::vector<std::string> split_result;
            boost::split(
                split_result, request.uri().path, boost::is_any_of("/"));

            if (split_result.size() < 6) {
              Logger::smf_api_server().warn("Requested URL is not implemented");
              response.write_head(
                  oai::common::sbi::http_status_code::NOT_IMPLEMENTED);
              response.end();
              return;
            }

            std::string scid         = split_result[split_result.size() - 3];
            std::string callback_api = split_result[split_result.size() - 2];
            std::string action       = split_result[split_result.size() - 1];
            Logger::smf_api_server().info(
                "smf_ref %s, method %s", scid.c_str(), action.c_str());

            // SM Policy Notification: Example of URI:
            // https://oai-smf::8080/nsmf-callback/1/sm-policy-control-notify/update
            if (boost::iequals(callback_api, "sm-policy-control-notify")) {
              try {
                if (boost::iequals(action, "update")) {
                  oai::_3gpp::model::SmPolicyNotification policyNotification =
                      {};
                  nlohmann::json::parse(msg.c_str()).get_to(policyNotification);
                  this->modify_sm_context_handler(
                      scid, policyNotification, response);

                } else if (boost::iequals(action, "terminate")) {
                  oai::_3gpp::model::TerminationNotification
                      terminationNotification = {};
                  nlohmann::json::parse(msg.c_str())
                      .get_to(terminationNotification);
                  this->terminate_policy_notification_handler(
                      scid, terminationNotification, response);
                } else {
                  response.write_head(http_status_code::BAD_REQUEST);
                  response.end();
                  return;
                }

              } catch (nlohmann::detail::exception& e) {
                Logger::smf_sbi().warn(
                    "Can not parse the JSON data (error: %s)!", e.what());
                response.write_head(http_status_code::BAD_REQUEST);
                response.end();
                return;
              } catch (std::exception& e) {
                Logger::smf_api_server().warn("Error: %s!", e.what());
                response.write_head(http_status_code::INTERNAL_SERVER_ERROR);
                response.end();
                return;
              }
            }

            // N1N2 transfer failure notification (TS 29.518 §5.2.2.3.2):
            // /nsmf-callback/v1/{seid}/n1n2-failure-notify/{trxn_id}
            if (boost::iequals(
                    callback_api,
                    smf_sbi_helper::SmfCallbackN1N2FailureNotify)) {
              this->n1n2_failure_notification_handler(
                  scid, action, msg, response);
              return;
            }

            // TODO:
            response.write_head(http_status_code::BAD_REQUEST);
            response.end();
            return;
          }
        });
      });

  running_server = true;

  if (enable_tls) {
    server.listen_and_serve(ec, tls, m_address, std::to_string(m_port));
  } else {
    server.listen_and_serve(ec, m_address, std::to_string(m_port));
  }

  Logger::smf_api_server().error("HTTP2 server status: %s", ec.message());

  running_server = false;
  Logger::smf_api_server().info("HTTP2 server fully stopped");
  return;
}

//------------------------------------------------------------------------------
void smf_http2_server::create_sm_contexts_handler(
    const SmContextMessage& smContextMessage, const response& response) {
  Logger::smf_api_server().info(
      "Handle PDU Session Create SM Context Request.");

  SmContextCreateData smContextCreateData = smContextMessage.getJsonData();
  std::string n1_sm_msg = smContextMessage.getBinaryDataN1SmMessage();
  Logger::smf_api_server().debug("N1 SM message: %s", n1_sm_msg.c_str());

  // Create a pdu_session_create_sm_context_request message and store
  // the necessary information
  Logger::smf_api_server().debug(
      "Create a pdu_session_create_sm_context_request message and store the "
      "necessary information");
  oai::app::smf::pdu_session_create_sm_context_request sm_context_req_msg = {};

  // Convert from SmContextMessage to pdu_session_create_sm_context_request
  xgpp_conv::sm_context_create_from_openapi(
      smContextMessage, sm_context_req_msg);

  // Set api root to be used as location header in HTTP response
  sm_context_req_msg.set_api_root(
      // m_address + ":" + std::to_string(m_port) +
      smf_sbi_helper::SmfPduSessionBase() +
      smf_sbi_helper::SmfPduSessionPathSmContexts);

  boost::shared_ptr<boost::promise<nlohmann::json>> p =
      boost::make_shared<boost::promise<nlohmann::json>>();
  boost::shared_future<nlohmann::json> f;
  f = p->get_future();

  // Generate ID for this promise (to be used in SMF-APP)
  uint32_t promise_id = m_smf_app->generate_promise_id();
  Logger::smf_api_server().debug("Promise ID generated %d", promise_id);
  m_smf_app->add_promise(promise_id, p);

  // Handle the pdu_session_create_sm_context_request message in smf_app
  std::shared_ptr<itti_sbi_create_sm_context_request> itti_msg =
      std::make_shared<itti_sbi_create_sm_context_request>(
          TASK_SMF_SBI, TASK_SMF_APP, promise_id);
  itti_msg->req          = sm_context_req_msg;
  itti_msg->http_version = 2;
  m_smf_app->handle_pdu_session_create_sm_context_request(itti_msg);

  boost::future_status status;
  // Wait for the result from APP and send reply to AMF
  status = f.wait_for(boost::chrono::milliseconds(FUTURE_STATUS_TIMEOUT_MS));
  if (status == boost::future_status::ready) {
    assert(f.is_ready());
    assert(f.has_value());
    assert(!f.has_exception());

    // Wait for the result from APP and send reply to AMF
    nlohmann::json sm_context_response = f.get();
    Logger::smf_api_server().debug("Got result for promise ID %d", promise_id);

    nlohmann::json json_data = {};
    std::string json_format  = {};
    bool n1_sm_msg_is_set    = false;
    bool n2_sm_info_is_set   = false;
    uint16_t http_code       = http_status_code::REQUEST_TIMEOUT;

    if (sm_context_response.find("http_code") != sm_context_response.end()) {
      http_code = sm_context_response["http_code"].get<int>();
    }

    if (sm_context_response.find("json_format") != sm_context_response.end()) {
      json_format = sm_context_response["json_format"].get<std::string>();
    }
    if (sm_context_response.find("json_data") != sm_context_response.end()) {
      json_data = sm_context_response["json_data"];
    }

    if (sm_context_response.find("n1_sm_message") !=
        sm_context_response.end()) {
      // json_data = sm_context_response["n1_sm_message"].get<std::string>();
      n1_sm_msg_is_set = true;
    }

    if (sm_context_response.find("n2_sm_information") !=
        sm_context_response.end()) {
      n2_sm_info_is_set = true;
    }

    std::string body = {};

    // Add header
    header_map h;

    if (n1_sm_msg_is_set and n2_sm_info_is_set) {
      mime_parser::create_multipart_related_content(
          body, json_data.dump(), oai::http::MIME_BOUNDARY,
          sm_context_response["n1_sm_message"].get<std::string>(),
          sm_context_response["n2_sm_information"].get<std::string>(),
          json_format);
      h.emplace(
          "content-type", header_value{
                              "multipart/related; boundary=" +
                              std::string(oai::http::MIME_BOUNDARY)});
    } else if (n1_sm_msg_is_set) {
      mime_parser::create_multipart_related_content(
          body, json_data.dump(), oai::http::MIME_BOUNDARY,
          sm_context_response["n1_sm_message"].get<std::string>(),
          multipart_related_content_part_e::NAS, json_format);
      h.emplace(
          "content-type", header_value{
                              "multipart/related; boundary=" +
                              std::string(oai::http::MIME_BOUNDARY)});
    } else if (n2_sm_info_is_set) {
      mime_parser::create_multipart_related_content(
          body, json_data.dump(), oai::http::MIME_BOUNDARY,
          sm_context_response["n2_sm_information"].get<std::string>(),
          multipart_related_content_part_e::NGAP, json_format);
      h.emplace(
          "content-type", header_value{
                              "multipart/related; boundary=" +
                              std::string(oai::http::MIME_BOUNDARY)});
    } else {
      h.emplace("content-type", header_value{json_format});
      body = json_data.dump().c_str();
    }

    // Location header
    if (sm_context_response.find("smf_context_uri") !=
        sm_context_response.end()) {
      Logger::smf_api_server().debug(
          "Add location header %s",
          sm_context_response["smf_context_uri"].get<std::string>().c_str());
      h.emplace(
          "location", header_value{sm_context_response["smf_context_uri"]
                                       .get<std::string>()
                                       .c_str()});
    }

    // content-type header
    //  h.emplace("content-type", header_value{json_format});
    //  response.write_head(http_code, h);

    // response.end(json_data.dump().c_str());

    response.write_head(http_code, h);
    response.end(body);

  } else {
    uint16_t http_code = http_status_code::REQUEST_TIMEOUT;
    response.write_head(http_code);
    response.end();
  }
}

//------------------------------------------------------------------------------
void smf_http2_server::update_sm_context_handler(
    const std::string& smf_ref,
    const SmContextUpdateMessage& smContextUpdateMessage,
    const response& response) {
  Logger::smf_api_server().info(
      "Handle PDU Session Update SM Context Request.");

  // Get the SmContextUpdateData from this message and process in smf_app
  Logger::smf_api_server().info(
      "Received a PDUSession_UpdateSMContext Request from AMF.");

  oai::app::smf::pdu_session_update_sm_context_request sm_context_req_msg = {};

  // Convert from SmContextUpdateMessage to
  // pdu_session_update_sm_context_request
  xgpp_conv::sm_context_update_from_openapi(
      smContextUpdateMessage, sm_context_req_msg);

  boost::shared_ptr<boost::promise<nlohmann::json>> p =
      boost::make_shared<boost::promise<nlohmann::json>>();
  boost::shared_future<nlohmann::json> f;
  f = p->get_future();

  // Generate ID for this promise (to be used in SMF-APP)
  uint32_t promise_id = m_smf_app->generate_promise_id();
  Logger::smf_api_server().debug("Promise ID generated %d", promise_id);
  m_smf_app->add_promise(promise_id, p);

  // Handle the itti_sbi_update_sm_context_request message in smf_app
  std::shared_ptr<itti_sbi_update_sm_context_request> itti_msg =
      std::make_shared<itti_sbi_update_sm_context_request>(
          TASK_SMF_SBI, TASK_SMF_APP, promise_id, smf_ref);
  itti_msg->req          = sm_context_req_msg;
  itti_msg->http_version = 2;
  m_smf_app->handle_pdu_session_update_sm_context_request(itti_msg);

  boost::future_status status;
  // Wait for the result from APP and send reply to AMF
  status = f.wait_for(boost::chrono::milliseconds(FUTURE_STATUS_TIMEOUT_MS));
  if (status == boost::future_status::ready) {
    assert(f.is_ready());
    assert(f.has_value());
    assert(!f.has_exception());

    // Wait for the result from APP and send reply to AMF
    nlohmann::json sm_context_response = f.get();
    Logger::smf_api_server().debug("Got result for promise ID %d", promise_id);

    nlohmann::json json_data = {};
    std::string body         = {};
    header_map h             = {};
    std::string json_format  = {};
    bool n1_sm_msg_is_set    = false;
    bool n2_sm_info_is_set   = false;
    uint16_t http_code       = http_status_code::REQUEST_TIMEOUT;

    if (sm_context_response.find("http_code") != sm_context_response.end()) {
      http_code = sm_context_response["http_code"].get<int>();
    }

    if (sm_context_response.find("json_format") != sm_context_response.end()) {
      json_format = sm_context_response["json_format"].get<std::string>();
    }
    if (sm_context_response.find("json_data") != sm_context_response.end()) {
      json_data = sm_context_response["json_data"];
    }

    if (sm_context_response.find("n1_sm_message") !=
        sm_context_response.end()) {
      // json_data = sm_context_response["n1_sm_message"].get<std::string>();
      n1_sm_msg_is_set = true;
    }

    if (sm_context_response.find("n2_sm_information") !=
        sm_context_response.end()) {
      n2_sm_info_is_set = true;
    }

    Logger::smf_api_server().debug("Json data %s", json_data.dump().c_str());

    if (n1_sm_msg_is_set and n2_sm_info_is_set) {
      mime_parser::create_multipart_related_content(
          body, json_data.dump(), oai::http::MIME_BOUNDARY,
          sm_context_response["n1_sm_message"].get<std::string>(),
          sm_context_response["n2_sm_information"].get<std::string>(),
          json_format);
      h.emplace(
          "content-type", header_value{
                              "multipart/related; boundary=" +
                              std::string(oai::http::MIME_BOUNDARY)});
    } else if (n1_sm_msg_is_set) {
      mime_parser::create_multipart_related_content(
          body, json_data.dump(), oai::http::MIME_BOUNDARY,
          sm_context_response["n1_sm_message"].get<std::string>(),
          multipart_related_content_part_e::NAS, json_format);
      h.emplace(
          "content-type", header_value{
                              "multipart/related; boundary=" +
                              std::string(oai::http::MIME_BOUNDARY)});
    } else if (n2_sm_info_is_set) {
      mime_parser::create_multipart_related_content(
          body, json_data.dump(), oai::http::MIME_BOUNDARY,
          sm_context_response["n2_sm_information"].get<std::string>(),
          multipart_related_content_part_e::NGAP, json_format);
      h.emplace(
          "content-type", header_value{
                              "multipart/related; boundary=" +
                              std::string(oai::http::MIME_BOUNDARY)});
    } else {
      h.emplace("content-type", header_value{json_format});
      body = json_data.dump().c_str();
    }

    response.write_head(http_code, h);
    response.end(body);
  } else {
    uint16_t http_code = http_status_code::REQUEST_TIMEOUT;
    response.write_head(http_code);
    response.end();
  }
}

//------------------------------------------------------------------------------
void smf_http2_server::release_sm_context_handler(
    const std::string& smf_ref,
    const SmContextReleaseMessage& smContextReleaseMessage,
    const response& response) {
  Logger::smf_api_server().info(
      "Handle PDU Session Release SM Context Request.");

  oai::app::smf::pdu_session_release_sm_context_request sm_context_req_msg = {};
  // Convert from SmContextReleaseMessage to
  // pdu_session_release_sm_context_request
  xgpp_conv::sm_context_release_from_openapi(
      smContextReleaseMessage, sm_context_req_msg);

  boost::shared_ptr<boost::promise<nlohmann::json>> p =
      boost::make_shared<boost::promise<nlohmann::json>>();
  boost::shared_future<nlohmann::json> f;
  f = p->get_future();

  // Generate ID for this promise (to be used in SMF-APP)
  uint32_t promise_id = m_smf_app->generate_promise_id();
  Logger::smf_api_server().debug("Promise ID generated %d", promise_id);
  m_smf_app->add_promise(promise_id, p);

  // handle Nsmf_PDUSession_UpdateSMContext Request
  Logger::smf_api_server().info(
      "Received a PDUSession_ReleaseSMContext Request: PDU Session Release "
      "request from AMF.");
  std::shared_ptr<itti_sbi_release_sm_context_request> itti_msg =
      std::make_shared<itti_sbi_release_sm_context_request>(
          TASK_SMF_SBI, TASK_SMF_APP, promise_id, smf_ref);
  itti_msg->req          = sm_context_req_msg;
  itti_msg->scid         = smf_ref;
  itti_msg->http_version = 2;
  m_smf_app->handle_pdu_session_release_sm_context_request(itti_msg);

  boost::future_status status;
  // wait for timeout or ready
  status = f.wait_for(boost::chrono::milliseconds(FUTURE_STATUS_TIMEOUT_MS));
  if (status == boost::future_status::ready) {
    assert(f.is_ready());
    assert(f.has_value());
    assert(!f.has_exception());

    // wait for the result from APP and send reply to AMF
    nlohmann::json sm_context_response = f.get();
    Logger::smf_api_server().debug("Got result for promise ID %d", promise_id);

    uint16_t http_code = http_status_code::REQUEST_TIMEOUT;
    if (sm_context_response.find("http_code") != sm_context_response.end()) {
      http_code = sm_context_response["http_code"].get<int>();
    }

    response.write_head(http_code);
    response.end();

  } else {
    uint16_t http_code = http_status_code::REQUEST_TIMEOUT;
    response.write_head(http_code);
    response.end();
  }
}

//------------------------------------------------------------------------------
void smf_http2_server::nf_status_notify_handler(
    const NotificationData& notificationData, const response& response) {
  Logger::smf_api_server().info(
      "NFStatusNotifyApiImpl, received a NF status notification...");

  nlohmann::json json_data = {};
  std::string content_type = "application/problem+json";

  // Handle the message in smf_app
  auto itti_msg =
      std::make_shared<itti_sbi_notification_data>(TASK_SMF_SBI, TASK_SMF_APP);
  itti_msg->notification_msg = notificationData;
  itti_msg->http_version     = 2;

  ProblemDetails problem_details = {};
  uint8_t http_code              = 0;
  header_map h;

  if (m_smf_app->handle_nf_status_notification(
          itti_msg, problem_details, http_code)) {
    http_code = 204;
    response.write_head(http_code, h);
    response.end();
  } else {
    to_json(json_data, problem_details);
    h.emplace("content-type", header_value{content_type});
    response.end(json_data.dump().c_str());
  }
}

//------------------------------------------------------------------------------
void smf_http2_server::n1n2_failure_notification_handler(
    const std::string& seid, const std::string& trxn_id,
    const std::string& body, const response& response) {
  Logger::smf_api_server().info(
      "Received an N1N2 transfer failure notification (SEID %s, trxn %s)",
      seid.c_str(), trxn_id.c_str());

  auto itti_msg =
      std::make_shared<itti_sbi_n1n2_message_transfer_failure_notification>(
          TASK_SMF_SBI, TASK_SMF_APP);

  // Both IDs are decimal numbers written by this SMF
  const auto to_u64 = [](const std::string& str, uint64_t& value) {
    const char* end = str.data() + str.size();
    auto [ptr, ec]  = std::from_chars(str.data(), end, value);
    return !str.empty() && ec == std::errc() && ptr == end;
  };
  if (!to_u64(seid, itti_msg->seid) || !to_u64(trxn_id, itti_msg->trxn_id)) {
    response.write_head(http_status_code::NOT_FOUND);
    response.end();
    return;
  }

  // cause and n1n2MsgDataUri are mandatory (TS 29.518 Table 6.1.6.2.30-1)
  try {
    const nlohmann::json json   = nlohmann::json::parse(body);
    itti_msg->cause             = json.at("cause").get<std::string>();
    itti_msg->n1n2_msg_data_uri = json.at("n1n2MsgDataUri").get<std::string>();
  } catch (const std::exception& e) {
    Logger::smf_api_server().warn("Invalid notification: %s", e.what());
    response.write_head(http_status_code::BAD_REQUEST);
    response.end();
    return;
  }

  response.write_head(
      m_smf_app->trigger_n1n2_failure_notification(itti_msg) ?
          http_status_code::NO_CONTENT :
          http_status_code::INTERNAL_SERVER_ERROR);
  response.end();
}

//------------------------------------------------------------------------------
void smf_http2_server::get_configuration_handler(const response& response) {
  Logger::smf_api_server().debug("Get SMF Configuration, handling...");

  header_map h;

  // Generate a promise and associate this promise to the ITTI message
  uint32_t promise_id = m_smf_app->generate_promise_id();
  Logger::smf_n1().debug("Promise ID generated %d", promise_id);

  boost::shared_ptr<boost::promise<nlohmann::json>> p =
      boost::make_shared<boost::promise<nlohmann::json>>();
  boost::shared_future<nlohmann::json> f = p->get_future();
  m_smf_app->add_promise(promise_id, p);

  // Handle the SMFConfiguration in smf_app
  std::shared_ptr<itti_sbi_smf_configuration> itti_msg =
      std::make_shared<itti_sbi_smf_configuration>(
          TASK_SMF_SBI, TASK_SMF_APP, promise_id);

  itti_msg->http_version = 2;
  itti_msg->promise_id   = promise_id;

  // TODO:
  m_smf_app->handle_sbi_get_configuration(itti_msg);

  boost::future_status status;
  // Wait for the result from APP and send reply to AMF
  status = f.wait_for(boost::chrono::milliseconds(FUTURE_STATUS_TIMEOUT_MS));
  if (status == boost::future_status::ready) {
    assert(f.is_ready());
    assert(f.has_value());
    assert(!f.has_exception());

    // result includes json content and http response code
    nlohmann::json result = f.get();
    Logger::smf_api_server().debug("Got result for promise ID %d", promise_id);

    // process data
    uint32_t http_response_code = 0;
    nlohmann::json json_data    = {};

    if (result.find(oai::http::kSbiResponseHttpResponseCode) != result.end()) {
      http_response_code =
          result[oai::http::kSbiResponseHttpResponseCode].get<int>();
    }

    if (http_response_code == 200) {
      if (result.find("content") != result.end()) {
        json_data = result["content"];
      }
      h.emplace("content-type", header_value{"application/json"});
      response.end(json_data.dump().c_str());
    } else {
      // Problem details
      if (result.find("ProblemDetails") != result.end()) {
        json_data = result["ProblemDetails"];
      }
      h.emplace("content-type", header_value{"application/problem+json"});
      response.end(json_data.dump().c_str());
    }
  } else {
    uint16_t http_code = http_status_code::REQUEST_TIMEOUT;
    response.write_head(http_code);
    response.end();
  }
}

//------------------------------------------------------------------------------
void smf_http2_server::update_configuration_handler(
    nlohmann::json& configuration_info, const response& response) {
  Logger::smf_api_server().debug("Update SMF Configuration, handling...");

  header_map h;

  // Generate a promise and associate this promise to the ITTI message
  uint32_t promise_id = m_smf_app->generate_promise_id();
  Logger::smf_n1().debug("Promise ID generated %d", promise_id);

  boost::shared_ptr<boost::promise<nlohmann::json>> p =
      boost::make_shared<boost::promise<nlohmann::json>>();
  boost::shared_future<nlohmann::json> f = p->get_future();
  m_smf_app->add_promise(promise_id, p);

  // Handle the SMFConfiguration in smf_app
  std::shared_ptr<itti_sbi_update_smf_configuration> itti_msg =
      std::make_shared<itti_sbi_update_smf_configuration>(
          TASK_SMF_SBI, TASK_SMF_APP, promise_id);

  itti_msg->http_version  = 2;
  itti_msg->promise_id    = promise_id;
  itti_msg->configuration = configuration_info;

  // TODO:
  m_smf_app->handle_sbi_update_configuration(itti_msg);

  boost::future_status status;
  // wait for timeout or ready
  status = f.wait_for(boost::chrono::milliseconds(FUTURE_STATUS_TIMEOUT_MS));
  if (status == boost::future_status::ready) {
    assert(f.is_ready());
    assert(f.has_value());
    assert(!f.has_exception());
    // Wait for the result from APP
    // result includes json content and http response code
    nlohmann::json result = f.get();
    Logger::smf_api_server().debug("Got result for promise ID %d", promise_id);

    // process data
    uint32_t http_response_code = 0;
    nlohmann::json json_data    = {};

    if (result.find(oai::http::kSbiResponseHttpResponseCode) != result.end()) {
      http_response_code =
          result[oai::http::kSbiResponseHttpResponseCode].get<int>();
    }

    if (http_response_code == 200) {
      if (result.find("content") != result.end()) {
        json_data = result["content"];
      }
      h.emplace("content-type", header_value{"application/json"});
      response.end(json_data.dump().c_str());
    } else {
      // Problem details
      if (result.find("ProblemDetails") != result.end()) {
        json_data = result["ProblemDetails"];
      }
      h.emplace("content-type", header_value{"application/problem+json"});
      response.end(json_data.dump().c_str());
    }
  } else {
    uint16_t http_code = http_status_code::REQUEST_TIMEOUT;
    response.write_head(http_code);
    response.end();
  }
}
//------------------------------------------------------------------------------
void smf_http2_server::create_event_subscription_handler(
    const NsmfEventExposure& nsmfEventExposure, const response& response) {
  Logger::smf_api_server().info("Received SmfCreateEventSubscription Request");

  header_map h;
  oai::app::smf::event_exposure_msg event_exposure = {};

  // Convert from NsmfEventExposure to event_exposure_msg
  xgpp_conv::smf_event_exposure_notification_from_openapi(
      nsmfEventExposure, event_exposure);

  // Handle the message in smf_app
  std::shared_ptr<itti_sbi_event_exposure_request> itti_msg =
      std::make_shared<itti_sbi_event_exposure_request>(
          TASK_SMF_SBI, TASK_SMF_APP);
  itti_msg->event_exposure = event_exposure;
  itti_msg->http_version   = 2;

  evsub_id_t sub_id = m_smf_app->handle_event_exposure_subscription(itti_msg);

  // Send response
  nlohmann::json json_data = {};
  to_json(json_data, nsmfEventExposure);

  if (sub_id != -1) {
    json_data["subId"] = std::to_string(sub_id);
    // Same URI the HTTP/1.1 server returns. This built
    //   host/nsmf-event-exposure/v1/subscriptions1
    // -- no port, and no separator before the id, so the id ran into the
    // collection name.
    h.emplace(
        "Location", header_value{
                        "http://" + m_address + ":" + std::to_string(m_port) +
                        smf_sbi_helper::SmfEventExposureBase() +
                        smf_sbi_helper::SmfEventExposurePathSubscriptions +
                        "/" + std::to_string(sub_id)});
  }

  h.emplace("content-type", header_value{"application/json"});
  response.write_head(http_status_code::CREATED, h);
  response.end(json_data.dump().c_str());
}

//------------------------------------------------------------------------------
void smf_http2_server::delete_event_subscription_handler(
    const std::string& sub_id, const response& response) {
  Logger::smf_api_server().info(
      "Received a request to remove event subscription %s", sub_id.c_str());

  header_map h;
  evsub_id_t id = {};
  try {
    id = std::stoi(sub_id);
  } catch (const std::exception& e) {
    Logger::smf_api_server().warn(
        "Unsubscribe request with a non-numeric subscription ID (%s)",
        sub_id.c_str());
    response.write_head(http_status_code::BAD_REQUEST, h);
    response.end();
    return;
  }

  if (m_smf_app->remove_event_subscription(id)) {
    response.write_head(http_status_code::NO_CONTENT, h);
    response.end();
    return;
  }

  nlohmann::json json_data       = {};
  ProblemDetails problem_details = {};
  problem_details.setCause("SUBSCRIPTION_NOT_FOUND");
  to_json(json_data, problem_details);
  h.emplace("content-type", header_value{"application/json"});
  response.write_head(http_status_code::NOT_FOUND, h);
  response.end(json_data.dump().c_str());
}

//------------------------------------------------------------------------------
void smf_http2_server::modify_sm_context_handler(
    const std::string& scid_str,
    const oai::_3gpp::model::SmPolicyNotification& smPolicyNotification,
    const response& response) {
  Logger::smf_api_server().info(
      "Received a PCF-initiated SM Policy Association Modification "
      "(SmPolicyNotification Request)");

  oai::app::smf::pdu_session_update_sm_context_request sm_context_req_msg = {};
  nlohmann::json sm_policy_notification                                   = {};

  to_json(sm_policy_notification, smPolicyNotification);
  sm_context_req_msg.set_json_data(sm_policy_notification);

  // Handle the message in smf_app
  boost::shared_ptr<boost::promise<nlohmann::json>> p =
      boost::make_shared<boost::promise<nlohmann::json>>();
  boost::shared_future<nlohmann::json> f;
  f = p->get_future();

  // Generate ID for this promise (to be used in SMF-APP)
  uint32_t promise_id = m_smf_app->generate_promise_id();
  Logger::smf_api_server().debug("Promise ID generated %d", promise_id);
  m_smf_app->add_promise(promise_id, p);

  // Handle the message in smf_app
  std::shared_ptr<itti_sbi_update_sm_context_request> itti_msg =
      std::make_shared<itti_sbi_update_sm_context_request>(
          TASK_SMF_SBI, TASK_SMF_APP, promise_id, scid_str);
  itti_msg->req                    = sm_context_req_msg;
  itti_msg->http_version           = 2;
  itti_msg->session_procedure_type = session_management_procedures_type_e::
      PDU_SESSION_MODIFICATION_PCF_INITIATED;
  m_smf_app->handle_pdu_session_update_sm_context_request(itti_msg);

  // TODO: use wait_for_result from common src
  boost::future_status status;
  // wait for timeout or ready
  status = f.wait_for(boost::chrono::milliseconds(FUTURE_STATUS_TIMEOUT_MS));
  if (status == boost::future_status::ready) {
    assert(f.is_ready());
    assert(f.has_value());
    assert(!f.has_exception());

    // Wait for the result from UPF and send reply to PCF
    nlohmann::json policy_notification_response = f.get();
    Logger::smf_api_server().debug("Got result for promise ID %d", promise_id);
    Logger::smf_api_server().debug(
        "Json data %s", policy_notification_response.dump().c_str());

    uint32_t http_response_code = http_status_code::OK;
    nlohmann::json json_data    = {};
    header_map h                = {};

    // Error responses are built as pdu_session_sm_policy_update_notify_response
    // (key "httpResponseCode"), while the success path completes the promise
    // with pdu_session_update_sm_context_response (key "http_code"). Read both,
    // otherwise a 204 full success falls back to "200 null".
    if (policy_notification_response.find(
            oai::http::kSbiResponseHttpResponseCode) !=
        policy_notification_response.end()) {
      http_response_code =
          policy_notification_response[oai::http::kSbiResponseHttpResponseCode]
              .get<int>();
    } else if (
        policy_notification_response.find("http_code") !=
        policy_notification_response.end()) {
      http_response_code = policy_notification_response["http_code"].get<int>();
    }

    if (http_response_code ==
        static_cast<uint32_t>(http_status_code::NO_CONTENT)) {
      response.write_head(http_status_code::NO_CONTENT);
      response.end();
    } else {
      // Error response - extract json_data which contains the
      // SmContextUpdateError
      if (policy_notification_response.find(oai::http::kSbiResponseJsonData) !=
          policy_notification_response.end()) {
        json_data =
            policy_notification_response[oai::http::kSbiResponseJsonData];
      } else if (
          policy_notification_response.find("json_data") !=
          policy_notification_response.end()) {
        json_data = policy_notification_response["json_data"];
      }
      if (http_response_code >= 400) {
        h.emplace("content-type", header_value{"application/problem+json"});
      } else {
        h.emplace("content-type", header_value{"application/json"});
      }
      response.write_head(http_response_code, h);
      response.end(json_data.dump().c_str());
    }
  } else {
    uint16_t http_code = http_status_code::REQUEST_TIMEOUT;
    response.write_head(http_code);
    response.end();
  }
}

//------------------------------------------------------------------------------
void smf_http2_server::terminate_policy_notification_handler(
    const std::string& scid,
    const oai::_3gpp::model::TerminationNotification& terminationNotification,
    const response& response) {
  Logger::smf_api_server().info(
      "Received a PCF-initiated SM Policy Association Termination Request "
      "(TerminationNotification Request)");

  // Send response to the PCF
  response.write_head(http_status_code::NO_CONTENT);
  response.end();

  // Process the request in APP
  oai::app::smf::pdu_session_release_sm_context_request sm_context_req_msg = {};
  nlohmann::json termination_notification                                  = {};

  to_json(termination_notification, terminationNotification);
  sm_context_req_msg.set_json_data(termination_notification);

  // Generate ID for this promise (to be used in SMF-APP)
  uint32_t promise_id = m_smf_app->generate_promise_id();
  Logger::smf_api_server().debug("Promise ID generated %d", promise_id);

  std::shared_ptr<itti_sbi_release_sm_context_request> itti_msg =
      std::make_shared<itti_sbi_release_sm_context_request>(
          TASK_SMF_SBI, TASK_SMF_APP, promise_id, scid);
  itti_msg->req          = sm_context_req_msg;
  itti_msg->http_version = 2;
  itti_msg->session_procedure_type =
      session_management_procedures_type_e::PDU_SESSION_RELEASE_PCF_INITIATED;
  m_smf_app->handle_pdu_session_release_sm_context_request(itti_msg);
}

//------------------------------------------------------------------------------
void smf_http2_server::stop() {
  Logger::smf_api_server().debug("HTTP2 server to be stopped");
  server.stop();
  while (running_server) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  Logger::smf_api_server().debug("HTTP2 server should be fully stopped");
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
}
