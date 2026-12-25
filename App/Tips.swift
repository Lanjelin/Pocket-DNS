import SwiftUI
import StoreKit

@MainActor
final class TipStore: ObservableObject {
    static let ids = ["coffee.small", "coffee.large"]
    @Published private(set) var products: [Product] = []
    @Published private(set) var loading = false
    @Published private(set) var purchasing: String?
    @Published private(set) var message: String?
    @Published private(set) var thanked = false

    init() {
        // Also handle approvals arriving after the purchase sheet or a relaunch.
        Task { [weak self] in
            for await update in StoreKit.Transaction.updates {
                await self?.receive(update)
            }
        }
    }

    func load() async {
        guard !loading else { return }
        loading = true
        defer { loading = false }
        do {
            let available = try await Product.products(for: Self.ids)
            products = Self.ids.compactMap { id in
                available.first { $0.id == id && $0.type == .consumable }
            }
        } catch {
            products = []
        }
    }

    func buy(_ product: Product) async {
        guard purchasing == nil else { return }
        purchasing = product.id
        defer { purchasing = nil }
        message = nil
        thanked = false
        do {
            switch try await product.purchase() {
            case .success(let result): await receive(result)
            case .pending: message = "Your tip is awaiting approval."
            case .userCancelled: break
            @unknown default: message = "The App Store couldn’t confirm your tip."
            }
        } catch {
            message = "Couldn’t confirm your tip. Check your App Store purchase history before trying again."
        }
    }

    private func receive(_ result: VerificationResult<StoreKit.Transaction>) async {
        guard case .verified(let transaction) = result else {
            message = "Apple couldn’t verify this purchase."
            return
        }
        guard Self.ids.contains(transaction.productID), transaction.productType == .consumable else { return }
        message = nil
        thanked = transaction.revocationDate == nil
        await transaction.finish()
    }
}

struct CoffeeView: View {
    @EnvironmentObject private var store: TipStore
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Form {
            Section {
                VStack(spacing: 12) {
                    Image(systemName: store.thanked ? "heart.fill" : "cup.and.saucer.fill")
                        .font(.largeTitle).foregroundStyle(.pink)
                        .symbolEffect(.bounce, value: store.thanked && !reduceMotion)
                        .accessibilityHidden(true)
                    Text(store.thanked ? "Thank you for supporting Pocket DNS!" : "Enjoying Pocket DNS?")
                        .font(.headline)
                    Text("Pocket DNS is free and open source. A coffee helps support continued development.")
                }
                .frame(maxWidth: .infinity).multilineTextAlignment(.center).padding(.vertical)
            }
            Section {
                if !AppStore.canMakePayments {
                    Text("In-app purchases aren’t available on this device.")
                } else {
                    ForEach(store.products, id: \.id) { product in
                        Button {
                            Task { await store.buy(product) }
                        } label: {
                            LabeledContent {
                                if store.purchasing == product.id { ProgressView() }
                                else { Text(product.displayPrice).foregroundStyle(Color.accentColor) }
                            } label: {
                                Text(product.displayName)
                            }
                        }
                        .disabled(store.purchasing != nil)
                    }
                    if store.loading {
                        ProgressView("Loading prices…")
                    } else if store.products.count < TipStore.ids.count {
                        Text("Some tips aren’t available right now.").foregroundStyle(.secondary)
                        Button("Try again") { Task { await store.load() } }
                            .disabled(store.purchasing != nil)
                    }
                    if let message = store.message { Text(message) }
                }
            } footer: {
                Text("Tips are optional, one-time purchases. They don’t unlock any features.")
            }
        }
        .navigationTitle("Buy me a coffee")
        .task { if AppStore.canMakePayments { await store.load() } }
    }
}
