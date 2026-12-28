package com.biometric.sample

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp

@Composable
fun SampleDiagnosticScreen(viewModel: SampleViewModel) {
    val state = viewModel.uiState
    val scrollState = rememberScrollState()

    MaterialTheme {
        Scaffold { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(16.dp)
                    .verticalScroll(scrollState),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Bank Biometric SDK Diagnostic Harness",
                    style = MaterialTheme.typography.titleLarge
                )

                OutlinedTextField(
                    value = state.serverUrl,
                    onValueChange = viewModel::updateServerUrl,
                    label = { Text("Verifier Server URL") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = state.userId,
                        onValueChange = viewModel::updateUserId,
                        label = { Text("User ID") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = state.alias,
                        onValueChange = viewModel::updateAlias,
                        label = { Text("Key Alias") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }

                PolicyToggleRow(
                    label = "Require StrongBox (Android strict)",
                    checked = state.requireStrongBox,
                    onCheckedChange = viewModel::updateRequireStrongBox
                )
                PolicyToggleRow(
                    label = "Overwrite Existing Key",
                    checked = state.overwriteExisting,
                    onCheckedChange = viewModel::updateOverwriteExisting
                )
                PolicyToggleRow(
                    label = "Request Hardware Attestation",
                    checked = state.requestAttestation,
                    onCheckedChange = viewModel::updateRequestAttestation
                )
                PolicyToggleRow(
                    label = "Explicit Confirmation Required",
                    checked = state.confirmationRequired,
                    onCheckedChange = viewModel::updateConfirmationRequired
                )

                HorizontalDivider()

                Button(
                    onClick = viewModel::checkCapability,
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("1. Check Capability")
                }

                Button(
                    onClick = viewModel::enrollHardwareKey,
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("2. Enroll Hardware Key")
                }

                Button(
                    onClick = viewModel::signAndVerifyTransfer,
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("3. Sign & Verify Transfer")
                }

                Button(
                    onClick = viewModel::runReplayAttackTest,
                    enabled = !state.isBusy && state.hasCachedReplayPayload,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("4. Replay Attack Test")
                }

                OutlinedButton(
                    onClick = viewModel::revokeKey,
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("5. Revoke Key")
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Redacted Status Log",
                        style = MaterialTheme.typography.titleMedium
                    )
                    OutlinedButton(onClick = viewModel::clearLogs) {
                        Text("Clear")
                    }
                }

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant
                    )
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (state.logs.isEmpty()) {
                            Text(
                                text = "No diagnostic events yet.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        } else {
                            state.logs.forEach { line ->
                                Text(
                                    text = "• $line",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))
            }
        }
    }
}

@Composable
private fun PolicyToggleRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(text = label, style = MaterialTheme.typography.bodyMedium)
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
