/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <gtest/gtest.h>

#include "3gpp_24.501.hpp"
#include "PduSessionModificationCommand.hpp"
#include "UPInterfaceType_anyOf.h"
#include "session_handler.hpp"
#include "smf_config_types.hpp"
#include "smf_pfcp_association.hpp"
#include "smf_qos_upf_edge.hpp"

using namespace oai::app::smf;
using namespace oai::_3gpp::model;

// =============================================================================
// Anonymous Namespace: Test Factory Helpers
// =============================================================================
namespace {

std::unique_ptr<session_handler> make_session_handler(
    pdu_session_type_e type = pdu_session_type_e::PDU_SESSION_TYPE_E_IPV4) {
  auto handler = std::make_unique<session_handler>(type);

  // Initialize session graph to prevent null pointer dereference during flow
  // lookups
  auto graph = std::make_shared<upf_graph>();
  handler->set_session_graph(graph);

  return handler;
}

// An N3 (access) edge, so that get_edge_for_qfi() can find it
std::shared_ptr<qos_upf_edge> make_access_edge(uint8_t qfi, bool is_default) {
  auto edge     = std::make_shared<qos_upf_edge>();
  edge->qfi.qfi = qfi;
  edge->type.setEnumValue(UPInterfaceType_anyOf::eUPInterfaceType_anyOf::N3);
  edge->default_qos = is_default;
  return edge;
}

// A session handler whose session graph has one access edge per QFI
std::unique_ptr<session_handler> make_session_handler_with_flows(
    const std::vector<uint8_t>& qfis) {
  auto handler = std::make_unique<session_handler>(
      pdu_session_type_e::PDU_SESSION_TYPE_E_IPV4);
  auto graph = std::make_shared<upf_graph>();
  oai::config::smf::upf upf_cfg("127.0.0.1", 8805, false, true, false, "");
  auto upf = std::make_shared<pfcp_association>(upf_cfg);
  for (const auto qfi : qfis) {
    graph->add_qos_flow_edge(upf, make_access_edge(qfi, qfi == qfis.front()));
  }
  handler->set_session_graph(graph);
  return handler;
}

oai::nas::QosRule make_qos_rule(uint8_t rule_id, uint8_t qfi) {
  oai::nas::QosRule rule;
  rule.SetQosRuleId(rule_id);
  rule.SetRuleOperationCode(
      oai::nas::
          kQosRuleRuleOperationCodeModifyExistingQosRuleAndReplaceAllPacketFilters);
  rule.SetQfi(qfi);
  return rule;
}

}  // namespace

// =============================================================================
// Release Flow Marking & Storage (TS 24.501 §9.11.4.12 & §9.11.4.13)
// =============================================================================

TEST(SessionHandlerTest, MarkQfiForRelease_CreatesAndStashesDeleteDescriptors) {
  auto handler = make_session_handler();

  pfcp::qfi_t target_qfi1;
  target_qfi1.qfi = 5;

  pfcp::qfi_t target_qfi2;
  target_qfi2.qfi = 9;

  // Mark flows for release
  handler->mark_qfi_for_release(target_qfi1);
  handler->mark_qfi_for_release(target_qfi2);

  // Retrieve stashed flows
  auto retrieved_list = handler->get_qos_flows_to_be_released();
  ASSERT_EQ(retrieved_list.size(), 2u);

  // Validate properties of the first marked flow
  const auto& release_flow = retrieved_list[0];
  EXPECT_TRUE(release_flow.to_be_removed);
  EXPECT_EQ(release_flow.qfi.qfi, 5);

  // Validate NAS QoS Rules contains a DELETE operation rule
  if (!release_flow.qos_rules.empty()) {
    const auto& qos_rule = release_flow.qos_rules.begin()->second;
    EXPECT_EQ(
        qos_rule.GetRuleOperationCode(),
        oai::nas::kQosRuleRuleOperationCodeDeleteExistingQosRule);
  }

  // Validate NAS QoS Flow Description contains DELETE operation
  const auto& flow_desc = release_flow.get_qos_flow_descriptions();
  EXPECT_EQ(flow_desc.GetQfi(), 5);
  EXPECT_EQ(
      flow_desc.GetOperationCode(),
      oai::nas::
          kQosFlowDescriptionRuleOperationCodeDeleteExistingQosFlowDescription);

  // Validate second marked flow
  EXPECT_EQ(retrieved_list[1].qfi.qfi, 9);
}

// =============================================================================
// Rollback Mechanics
// =============================================================================

TEST(SessionHandlerTest, ClearQosFlowsToBeReleased_EmptiesTheStashForRollback) {
  auto handler = make_session_handler();

  pfcp::qfi_t target_qfi;
  target_qfi.qfi = 7;

  // Mark a flow (simulating a PCF-initiated removal request)
  handler->mark_qfi_for_release(target_qfi);

  auto before_clear = handler->get_qos_flows_to_be_released();
  ASSERT_EQ(before_clear.size(), 1u);

  // Clear the stash (simulating a UPF N4 rejection rollback)
  handler->clear_qos_flows_to_be_released();

  auto after_clear = handler->get_qos_flows_to_be_released();
  EXPECT_TRUE(after_clear.empty());
}

// =============================================================================
// Bitrate Unit Conversions (TS 24.501)
// =============================================================================

TEST(SessionHandlerTest, ParseNasValueUnitToBps_CalculatesBitratesCorrectly) {
  // Unit = 0 (Value is in bps directly)
  EXPECT_EQ(session_handler::parse_nas_value_unit_to_bps(100, 0), 100u);

  // Unit = 1 (Multiples of 1 Kbps = 1024 bps)
  EXPECT_EQ(session_handler::parse_nas_value_unit_to_bps(1, 1), 1024u);

  // Unit = 2 (Multiples of 4 Kbps = 4096 bps)
  EXPECT_EQ(session_handler::parse_nas_value_unit_to_bps(1, 2), 4096u);
}
// =============================================================================
// Resource release without a session graph
// =============================================================================

// A PDU session rejected before UPF selection (e.g. UE IP address pool
// exhausted) has no session graph. A later INITIAL_REQUEST with the same PDU
// Session ID releases that stale session, which calls deallocate_resources().
TEST(SessionHandlerTest, DeallocateResources_WithoutSessionGraph_DoesNothing) {
  session_handler handler(pdu_session_type_e::PDU_SESSION_TYPE_E_IPV4);
  ASSERT_FALSE(handler.has_session_graph());

  handler.deallocate_resources();

  EXPECT_FALSE(handler.has_session_graph());
}

// =============================================================================
// UE-requested QoS rule update (TS 24.501 §6.4.2.2, §9.11.4.13)
// =============================================================================

// The QoS rule IE carries both a QoS rule identifier and a QFI. The rule is
// bound to the QoS flow of its QFI, not to a flow whose QFI equals the rule id.
TEST(SessionHandlerTest, UpdateQosRule_UsesTheFlowOfTheRuleQfi) {
  auto handler = make_session_handler_with_flows({1, 5});
  handler->add_qos_rule(make_qos_rule(1, 5));

  auto flow = handler->update_qos_rule(make_qos_rule(1, 5));

  EXPECT_EQ(flow.qfi.qfi, 5);
}

// A UE-requested new QoS rule gets a generated rule id (e.g. 2) that is not
// the QFI of any flow. This must not crash the SMF.
TEST(
    SessionHandlerTest, UpdateQosRule_RuleIdWithoutFlowOfThatQfi_DoesNotCrash) {
  auto handler = make_session_handler_with_flows({1});
  handler->add_qos_rule(make_qos_rule(2, 1));

  auto flow = handler->update_qos_rule(make_qos_rule(2, 1));

  EXPECT_EQ(flow.qfi.qfi, 1);
}

TEST(SessionHandlerTest, UpdateQosRule_UnknownQfi_ReturnsNoFlow) {
  auto handler = make_session_handler_with_flows({1});
  handler->add_qos_rule(make_qos_rule(3, 7));

  auto flow = handler->update_qos_rule(make_qos_rule(3, 7));

  EXPECT_EQ(flow.qfi.qfi, 0);
}

// =============================================================================
// Release-only PDU Session Modification Command (TS 24.501 §8.3.9)
// =============================================================================
namespace {

// DELETE QoS rule as build_release_flow() makes it, with the rule ID that the
// QoS flow edge holds in a live session (the test graph has no edge).
oai::nas::QosRule make_delete_rule(uint8_t rule_id, uint8_t qfi) {
  oai::nas::QosRule rule = {};
  rule.SetQosRuleId(rule_id);
  rule.SetRuleOperationCode(
      oai::nas::kQosRuleRuleOperationCodeDeleteExistingQosRule);
  rule.SetNumberOfPacketFilters(0);
  rule.SetQfi(qfi);
  return rule;
}

// The command smf_n1 builds when a PCF update only removes a QoS flow:
// 5GSM cause, Session-AMBR, the DELETE QoS rules (left out when empty) and the
// DELETE QoS flow description.
oai::nas::PduSessionModificationCommand make_release_only_command(
    const std::vector<oai::nas::QosRule>& rule_list,
    const oai::nas::QosFlowDescription& description) {
  oai::nas::PduSessionModificationCommand cmd = {};
  cmd.SetHeader(1, 0x30);

  oai::nas::_5gsmCause cause = {};
  cause.SetValue(111);  // Protocol error, unspecified
  cmd.Set5gsmCause(cause);

  oai::nas::SessionAmbr ambr = {};
  ambr.SetUnitForDownlink(6);  // Mbps
  ambr.SetSessionAmbrForDownlink(100);
  ambr.SetUnitForUplink(6);
  ambr.SetSessionAmbrForUplink(100);
  cmd.SetSessionAmbr(ambr);

  if (!rule_list.empty()) {
    oai::nas::QosRules rules = {};
    rules.Set(rule_list);
    cmd.SetAuthorizedQosRules(rules);
  }

  oai::nas::QosFlowDescriptions descriptions = {};
  descriptions.Set({description});
  cmd.SetAuthorizedQosFlowDescriptions(descriptions);
  return cmd;
}

// Encodes into a buffer of exactly GetLength(), as smf_n1 does, then decodes
// it back as the UE would and checks the DELETE QoS flow description.
void expect_encodes_and_decodes(oai::nas::PduSessionModificationCommand& cmd) {
  const uint32_t length = cmd.GetLength();
  std::vector<uint8_t> buf(length);
  const int encoded = cmd.Encode(buf.data(), length);
  ASSERT_EQ(encoded, (int) length);

  oai::nas::PduSessionModificationCommand decoded = {};
  ASSERT_EQ(decoded.Decode(buf.data(), encoded), encoded);

  std::optional<oai::nas::SessionAmbr> ambr = {};
  decoded.GetSessionAmbr(ambr);
  EXPECT_TRUE(ambr.has_value());

  std::optional<oai::nas::QosFlowDescriptions> descriptions = {};
  decoded.GetAuthorizedQosFlowDescriptions(descriptions);
  ASSERT_TRUE(descriptions.has_value());
  std::vector<oai::nas::QosFlowDescription> list = {};
  descriptions.value().Get(list);
  ASSERT_EQ(list.size(), 1u);
  EXPECT_EQ(list[0].GetQfi(), 4);
  EXPECT_EQ(
      list[0].GetOperationCode(),
      oai::nas::
          kQosFlowDescriptionRuleOperationCodeDeleteExistingQosFlowDescription);
}

}  // namespace

TEST(SessionHandlerTest, ReleaseDescriptors_EncodeToTheirDeclaredLength) {
  auto handler = make_session_handler();
  pfcp::qfi_t qfi;
  qfi.qfi = 4;
  handler->mark_qfi_for_release(qfi);
  const auto released = handler->get_qos_flows_to_be_released().at(0);

  // GetLength() sizes the N1 buffer, so each IE must encode to exactly the
  // length it declares, or the message encode runs out of buffer.
  uint8_t buf[256]         = {};
  const auto rule          = make_delete_rule(2, 4);
  oai::nas::QosRules rules = {};
  rules.Set({rule});
  EXPECT_EQ(rule.Encode(buf, sizeof(buf)), rule.GetIeLength());
  EXPECT_EQ(rules.Encode(buf, sizeof(buf)), (int) rules.GetIeLength());

  const auto description = released.get_qos_flow_descriptions();
  oai::nas::QosFlowDescriptions descriptions = {};
  descriptions.Set({description});
  EXPECT_EQ(description.Encode(buf, sizeof(buf)), description.GetLength());
  EXPECT_EQ(
      descriptions.Encode(buf, sizeof(buf)), (int) descriptions.GetIeLength());
}

TEST(SessionHandlerTest, ReleaseOnlyModificationCommand_EncodesAndDecodes) {
  auto handler = make_session_handler();
  pfcp::qfi_t qfi;
  qfi.qfi = 4;
  handler->mark_qfi_for_release(qfi);
  const auto released = handler->get_qos_flows_to_be_released().at(0);

  auto cmd = make_release_only_command(
      {make_delete_rule(2, 4)}, released.get_qos_flow_descriptions());
  expect_encodes_and_decodes(cmd);

  // The optional QoS rules IE carries its IEI, so the UE finds the rule
  oai::nas::PduSessionModificationCommand decoded = {};
  std::vector<uint8_t> buf(cmd.GetLength());
  decoded.Decode(buf.data(), cmd.Encode(buf.data(), buf.size()));
  std::optional<oai::nas::QosRules> rules = {};
  decoded.GetAuthorizedQosRules(rules);
  EXPECT_TRUE(rules.has_value());
}

TEST(
    SessionHandlerTest,
    ReleaseOnlyModificationCommand_WithoutQosRules_EncodesAndDecodes) {
  // No QoS flow edge, so mark_qfi_for_release() has no rule ID and stashes
  // no DELETE QoS rule: the command must still be valid without that IE.
  auto handler = make_session_handler();
  pfcp::qfi_t qfi;
  qfi.qfi = 4;
  handler->mark_qfi_for_release(qfi);
  const auto released = handler->get_qos_flows_to_be_released().at(0);
  ASSERT_TRUE(released.qos_rules.empty());

  auto cmd =
      make_release_only_command({}, released.get_qos_flow_descriptions());
  expect_encodes_and_decodes(cmd);
}
