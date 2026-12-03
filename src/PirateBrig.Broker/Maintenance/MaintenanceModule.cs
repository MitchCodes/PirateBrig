using PirateBrig.Core;

namespace PirateBrig.Broker.Maintenance;

/// <summary>Controlled maintenance: plans, independent approval, durable worker. Attached to a runtime before it starts.</summary>
public sealed class MaintenanceModule
{
    public required PlanStore Store { get; init; }
    public required MaintenanceWindows Windows { get; init; }
    public required ClockGuard ClockGuard { get; init; }
    public required SubjectObserver Observer { get; init; }
    public required PlanService Plans { get; init; }
    public required OperationWorker Worker { get; init; }
    public required MaintenanceOptions Options { get; init; }

    public static MaintenanceModule Attach(BrokerRuntime runtime) => Attach(runtime, startWorker: true);

    public static MaintenanceModule Attach(BrokerRuntime runtime, bool startWorker, MaintenanceOptions? options = null)
    {
        options ??= new MaintenanceOptions();
        var store = new PlanStore(runtime.Database, runtime.Clock);
        var windows = new MaintenanceWindows(runtime.Database);
        var guard = new ClockGuard(runtime.Database, runtime.Clock);
        var observer = new SubjectObserver(runtime.Observations);
        var worker = new OperationWorker(runtime, store, windows, guard, options);
        var lifecycle = new LifecycleExecutor(runtime, observer);
        foreach (var action in ProviderActions.All) worker.Executors[action] = lifecycle;

        var plans = new PlanService(runtime, store, windows, guard, observer, options, worker.Wake, worker.Executors);
        plans.Register();

        var module = new MaintenanceModule { Store = store, Windows = windows, ClockGuard = guard, Observer = observer, Plans = plans, Worker = worker, Options = options };
        runtime.Extensions[typeof(MaintenanceModule)] = module;
        runtime.EnabledPhase = Math.Max(runtime.EnabledPhase, 3);
        runtime.AddDisposable(worker);
        runtime.AddStatus(() => new
        {
            module = "maintenance",
            emergencyStop = store.EmergencyStopEngaged,
            clockTrustworthy = guard.IsTrustworthy(),
            openOperations = store.ListOperations(onlyNonTerminal: true).Count,
            heldLocks = store.HeldLocks().Count,
            approverMayBeAgentIdentity = runtime.Options.SingleAccountMode,
        });

        PirateBrig.Broker.Deployment.DeploymentModule.Attach(runtime, module);
        if (startWorker) worker.Start();
        return module;
    }
}
