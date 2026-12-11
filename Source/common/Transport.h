#pragma once
#include "CatalogView.h"
#include "WinSupport.h"
#include <span>
#include <vector>

namespace Detourist
{
struct RecordView
{
    const Event& event;
    std::span<const std::byte> payload;
    int64_t entryTimestamp = 0;
    uint32_t inputBytes = 0;
};

struct Record
{
    Event event{};
    std::vector<std::byte> payload;
    int64_t entryTimestamp = 0;
    uint32_t inputBytes = 0;
    operator RecordView() const { return {event, payload, entryTimestamp, inputBytes}; }
};

class Transport
{
public:
    ~Transport();
    Transport() = default;
    explicit Transport(TransportStartup& startup) noexcept;
    Transport(const Transport&) = delete;
    Transport& operator=(const Transport&) = delete;
    void Create(const std::wstring& name, uint32_t processId, uint32_t bufferLimit, uint32_t stackDepth,
        uint64_t captureMask, bool followChildren, const std::wstring& catalogName = {});
    [[nodiscard]] bool Open(const std::wstring& name, uint32_t processId = 0, bool bindCatalog = true);
    [[nodiscard]] bool Open(uint64_t captureIdentity, bool bindCatalog = true);
    [[nodiscard]] bool Open(HANDLE mapping, uint64_t captureIdentity, bool bindCatalog = true);
    TransportHandles DuplicateTo(HANDLE process, HANDLE startupThread = nullptr) const;
    static void CloseRemote(HANDLE process, const TransportHandles& handles);
    [[nodiscard]] Slot* Acquire();
    void Publish(Slot* slot);
    void Publish(Event event, std::span<const std::byte> payload);
    uint32_t PayloadCapacity() const { return layout_.payloadCapacity; }
    [[nodiscard]] bool Read(Record& record);
    // Borrowed records remain valid until their consumer returns.
    template<class Consumer>
    uint32_t ReadBatch(uint32_t limit, const Consumer& consume)
    {
        return ReadBatch(limit, &consume, [](const void* context, const RecordView& record)
        {
            (*static_cast<const Consumer*>(context))(record);
        });
    }
    // Recovers entries still deferred by threads that a process exit terminated mid-call; call after the
    // producing process has exited and ReadBatch has drained the queue.
    template<class Consumer>
    uint32_t ReadAbandoned(const Consumer& consume)
    {
        return ReadAbandoned(&consume, [](const void* context, const RecordView& record)
        {
            (*static_cast<const Consumer*>(context))(record);
        });
    }
    [[nodiscard]] bool CollectorAlive() const;
    LONG RequestThreadIds(DWORD* ids, DWORD capacity, DWORD* count) noexcept;
    void ServiceThreadIds(HANDLE process, DWORD pid) noexcept;
    void Stop();
    SharedHeader* Header() const { return header_; }
    const CatalogView& Catalog() const { return catalog_; }
    const std::wstring& Name() const { return name_; }
    HANDLE DataEvent() const { return data_.get(); }
    HANDLE ReadyEvent() const { return ready_.get(); }
    HANDLE ResumeEvent() const { return resume_.get(); }
    HANDLE BreakEvent() const { return break_.get(); }
    HANDLE BootstrapReleaseEvent() const { return bootstrapRelease_.get(); }
    HANDLE StartupThread() const { return startupThread_.get(); }
    static std::byte* Payload(Slot* slot)
    {
        return reinterpret_cast<std::byte*>(slot) + sizeof(Slot) + slot->bufferDelta + slot->payloadOffset;
    }
private:
    [[nodiscard]] bool BindEvents(bool create);
    [[nodiscard]] bool Map(uint32_t processId, uint64_t captureIdentity = 0);
    [[nodiscard]] bool MapCatalog(bool bindCatalog);
    [[nodiscard]] Slot* ReadSlot(uint32_t index) const;
    [[nodiscard]] OverflowSlot* ReadOverflow(uint32_t index) const;
    uint32_t ReadBatch(uint32_t limit, const void* context, void (*consume)(const void*, const RecordView&));
    uint32_t ReadAbandoned(const void* context, void (*consume)(const void*, const RecordView&));
    SharedHeader* header_ = nullptr;
    PoolLayout layout_{};
    std::vector<uint32_t> pendingSlots_;
    std::wstring name_;
    Handle mapping_, data_, space_, ready_, resume_, break_, controller_, bootstrapRelease_;
    Handle catalogMapping_, startupThread_;
    void* catalogView_ = nullptr;
    CatalogView catalog_;
};
}
