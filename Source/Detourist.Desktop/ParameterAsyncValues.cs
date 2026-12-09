using System.Text.Json;

namespace Detourist.Desktop;

public static partial class ParameterValues
{
    private static void AddAsyncCompletion(List<ParameterProperty> rows, JsonElement call,
        Dictionary<uint, List<MemorySnapshot>> output)
    {
        if (!call.TryGetProperty("completion", out var completion)) return;
        var source = (AsyncIoSource)completion.Number("source") switch
        {
            AsyncIoSource.Result => "Result Query", AsyncIoSource.CompletionPort => "Completion Port",
            AsyncIoSource.Apc => "APC", AsyncIoSource.Event => "Event Wait",
            AsyncIoSource.Return => "API Return", AsyncIoSource.Rpc => "RPC Completion", _ => "Unknown"
        };
        var rpc = completion.Number("domain") == (long)AsyncIoDomain.Rpc;
        var root = new ParameterProperty
        {
            Name = rpc ? "RPC Completion" : "I/O Completion", SignatureType = new("Completion"),
            OutputLabel = rpc ? source : $"{completion.Number("transferred")} bytes · {source}"
        };
        void Add(string name, string type, ulong? value = null, string? text = null) => root.Children.Add(new()
        {
            Name = name, SignatureType = ParameterType.Infer(type), Level = 1, Output = value, OutputLabel = text
        });
        Add("Final Status", completion.Number("domain") == (long)AsyncIoDomain.NtStatus ? "NTSTATUS" : "DWORD",
            ParameterType.ParseHex(completion.Text("status")));
        if (!rpc)
        {
            Add("Transferred", "SIZE_T", (ulong)completion.Number("transferred"));
            Add("I/O Flags", "DWORD", (ulong)completion.Number("ioFlags"));
        }
        Add("Observed After", "Duration", text: $"{completion.Decimal("elapsedUs"):N1} µs");
        Add("Control Block", "void *", ParameterType.ParseHex(completion.Text("control")));
        Add("Observer Call", "UINT64", (ulong)completion.Number("observer"));
        Add("Observer Thread", "DWORD", (ulong)completion.Number("tid"));

        // Completion descriptors retain submission addresses even when the original WSABUF array is gone.
        foreach (var buffer in completion.Items("buffers"))
        {
            var parameter = (uint)buffer.Number("parameter");
            var index = (uint)buffer.Number("index");
            var memory = output.GetValueOrDefault(parameter, []).FirstOrDefault(value =>
                value.Kind == (int)ValueKind.Bytes &&
                (index == uint.MaxValue ? !value.HasAny(ValueFlags.ReferencedData) :
                    value.HasAny(ValueFlags.ReferencedData) && value.Tag == index));
            var row = new ParameterProperty
            {
                Name = $"Buffer {parameter}" + (index == uint.MaxValue ? "" : $"[{index}]"),
                SignatureType = new("Bytes"), Level = 1,
                OutputMemory = memory,
                OutputLabel = $"{buffer.Number("completed")} / {buffer.Number("requested")} bytes" +
                    (memory is not null && memory.Bytes.Length < buffer.Number("completed") ?
                        $" · {memory.Bytes.Length} captured" : "") +
                    (memory is not null && memory.State.Length > 0 ? $" · {memory.State}" : "")
            };
            row.Children.Add(new()
            {
                Name = "Address", SignatureType = new("void *", Kind: "Pointer"), Level = 2,
                Output = ParameterType.ParseHex(buffer.Text("address"))
            });
            root.Children.Add(row);
        }
        if (completion.Number("flags") != 0) Add("Descriptors", "Capture State", text:
            (completion.Number("flags") & (long)ValueFlags.Unreadable) != 0 ? "Some Descriptors Unreadable" :
            "Descriptor Limit Reached");
        rows.Add(root);
    }
}
