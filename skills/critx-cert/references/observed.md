# Shipped fixture behavior

The shipped assurance-case fixture in `examples/assurance-case/` intentionally leaves one Goal undeveloped. Its raw `critx.inventory/1` audit passes completely because every file matches its digest, while `assess` keeps that incomplete Goal visible as an `Unknown` completeness obligation.
