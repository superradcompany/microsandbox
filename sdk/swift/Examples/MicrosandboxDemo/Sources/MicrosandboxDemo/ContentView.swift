import SwiftUI

struct ContentView: View {
    @StateObject private var vm = SandboxViewModel()

    private let quickCommands: [(title: String, cmd: String)] = [
        ("uname -a", "uname -a"),
        ("hello (script)", "hello"),
        ("patch check", "cat /app/patched.txt"),
        ("cpu & ram", "nproc && free -m"),
        ("/workspace", "ls -la /workspace && cat /workspace/README.txt"),
        ("write /tmp", "echo saved-from-swift > /tmp/note.txt && cat /tmp/note.txt"),
    ]

    var body: some View {
        VStack(spacing: 10) {
            headerBar
            controlButtons
            quickCommandChips
            terminalOutput
            commandBar
        }
        .padding(14)
        .background(Color(red: 0.043, green: 0.051, blue: 0.071).ignoresSafeArea())
        .preferredColorScheme(.dark)
    }

    private var headerBar: some View {
        HStack {
            Text("Microsandbox")
                .font(.headline.bold())
                .foregroundStyle(.white)
            Spacer()
            HStack(spacing: 6) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 9, height: 9)
                Text(vm.state.label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var statusColor: Color {
        switch vm.state {
        case .idle: return .gray
        case .booting: return .yellow
        case .running: return .green
        case .suspended: return .cyan
        case .error: return .red
        }
    }

    private var controlButtons: some View {
        HStack(spacing: 8) {
            Button {
                Task { await vm.bootOrResume() }
            } label: {
                Text("Boot / Resume")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
            }
            .buttonStyle(.borderedProminent)
            .tint(.cyan)
            .disabled(vm.isBusy)

            Button("Suspend") {
                Task { await vm.suspend() }
            }
            .buttonStyle(.bordered)
            .disabled(vm.isBusy)

            Button("Metrics") {
                Task { await vm.showMetrics() }
            }
            .buttonStyle(.bordered)

            Button("Reset") {
                Task { await vm.reset() }
            }
            .buttonStyle(.bordered)
            .disabled(vm.isBusy)
        }
    }

    private var quickCommandChips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(quickCommands, id: \.title) { item in
                    Button(item.title) {
                        Task { await vm.runCommand(item.cmd) }
                    }
                    .font(.system(.caption, design: .monospaced))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Color.white.opacity(0.08))
                    .clipShape(Capsule())
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var terminalOutput: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 4) {
                    ForEach(vm.lines) { line in
                        Text(line.text)
                            .font(.system(.footnote, design: .monospaced))
                            .foregroundStyle(colorFor(line.kind))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .id(line.id)
                    }
                }
                .padding(12)
            }
            .background(Color(red: 0.027, green: 0.035, blue: 0.051))
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .stroke(Color.white.opacity(0.1), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .onChange(of: vm.lines.count) { _ in
                if let last = vm.lines.last {
                    proxy.scrollTo(last.id, anchor: .bottom)
                }
            }
        }
    }

    private func colorFor(_ kind: SandboxViewModel.TerminalLine.Kind) -> Color {
        switch kind {
        case .command: return .cyan
        case .stdout: return .white
        case .stderr: return .red
        case .system: return .gray
        case .ok: return .green
        }
    }

    private var commandBar: some View {
        HStack(spacing: 8) {
            TextField("Run Linux command...", text: $vm.commandInput)
                .font(.system(.body, design: .monospaced))
                .textFieldStyle(.roundedBorder)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                #endif
                .onSubmit {
                    Task { await vm.runCommand() }
                }

            Button("Run") {
                Task { await vm.runCommand() }
            }
            .buttonStyle(.borderedProminent)
            .tint(.cyan)
        }
    }
}
