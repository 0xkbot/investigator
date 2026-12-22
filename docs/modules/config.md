# 配置

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/config.h`、`src/config.cpp` |
| 本模块 | 启动配置位置、字段、默认值与读取 |
| 调用方 / 依赖 | 启动、[LLM](llm.md)、[agent](agent.md)、[script](tools/script.md)；[common 编码](common.md) |
| 生命周期 | 启动读取一次，之后全进程只读 |
| 工作目录 | 不属于配置；由[store](store.md#工作目录)在启动时创建并切换 |

## 配置位置

| 文件 | 位置 / 内容 |
|---|---|
| config.json | 可执行文件同目录；不存在、不可读或 JSON 无效则打印原因并结束，不查其它位置、不生成默认文件 |
| 发行测试配置 | 与 investigator.exe 同目录，显式选取已测试文件，原样复制；可含已验证服务配置与凭据 |
| [config.example.json](../../config.example.json) | 同目录附带，必须与仓库一致、API key 为空；CMake 构建及重建后更新副本 |
| 模板 `_说明` | 标准 JSON 字段，说明用法及全部配置字段的作用、类型、必填性、默认值、可选值 |
| 模板 `_方言示例` | 五种方言 llm 对象、适配差异与官方文档入口；不代表模型已在线验证 |
| 说明与示例 | 加载器忽略，不引入 JSON 注释、不透传请求 |
| 切换服务 | 选中示例 llm 替换顶层，填写端点、模型、凭据；预算以部署为准 |
| 更新已有部署 | 保留现场配置，程序不生成或覆盖 |
| 发行配置与模板 | 显式 auto_mode=true；全人工审批设 false，具体流程归[script](tools/script.md) |

```text
python3 tools/package_release.py <发行暂存目录> <已测试的config.json路径> <输出.zip路径>
```

| 打包控制位置 | 事件 / 守卫 | 动作 | 后继 |
|---|---|---|---|
| 输入 | 暂存目录含已构建主程序、随包程序、数据、构建记录；非已有部署目录 | 显式接收测试配置，输出 ZIP 位于暂存目录外 | 校验 |
| 校验 | 配置与模板可解析 JSON | 原样复制两者到暂存根部，复制[日志审计查看器](../log-audit.md#发行打包)及资源 | 压缩 |
| 校验 | 配置缺失或无效 | 停止，不交付缺配置包 | 失败 |
| 压缩 | 成功 | 压缩整个目录，生成 `.zip.sha256` | 完成 |

测试配置不能由模板替代或自动猜测；打包与检查不输出内容或凭据。

## 接口

```cpp
enum class LlmDialect { DeepSeek, Qwen, Glm, Ollama, Workbuddy };

struct LlmConfig {
    std::string endpoint;                  // 基址，不含 /chat/completions；保留结尾斜杠的写法也接受
    std::string api_key;                   // 空时不发送 Authorization
    std::string model;
    LlmDialect dialect;                    // 决定思考字段、附加请求字段与输出上限字段名
    bool stream;                           // 请求和解析 SSE；Workbuddy 默认 true，其余默认 false
    std::string reasoning_effort;          // 原样写入请求；模型不接受时由提供方报错
    std::uint32_t max_output_tokens;       // 单次回复的输出上限
    std::uint32_t working_context_tokens;  // 活跃上下文的 Token 预算，不是模型总窗口
    std::uint32_t eviction_trigger_percent; // 上一轮 input_tokens 占活跃上下文的比例达到此值时提前驱逐
    std::uint32_t call_timeout_seconds;    // 传输阶段超时的基数，按 [LLM](llm.md#传输) 分配
};

struct Config {
    LlmConfig llm;
    bool auto_mode;                         // 真时调查脚本直接执行，处置脚本仅风险判定低危时自动执行
    bool investigation_only;                // 真时不允许转入处置阶段
    std::optional<std::string> initial_command; // 首轮交给通用任务的初始命令；原字段缺席或为空串时加载后为 nullopt
    std::uint32_t script_timeout_seconds;   // 单个脚本的执行时限
};

extern Config g_config; // load_config 成功后才有效；之后全进程只读

// 读取 config.json。成功时填充 g_config 并返回 true；
// JSON 库读取字段或数值转换失败时打印原因并返回 false，由启动流程结束运行。
bool load_config();
```

## 实现要点

### 字段读取

| 字段 | 必填 / 默认 |
|---|---|
| llm.endpoint、model、dialect、working_context_tokens、max_output_tokens | 必填，JSON at 读取；缺席/类型错误失败 |
| llm.api_key | 空串 |
| llm.reasoning_effort | high |
| llm.stream | workbuddy 为 true，其余 false |
| llm.eviction_trigger_percent | 80 |
| llm.call_timeout_seconds | 300 |
| script_timeout_seconds | 600 |
| auto_mode、investigation_only | false |
| initial_command | 缺席/空串归一 nullopt；消费方只查 has_value() |

| 类型 / 使用条件 | 规则 |
|---|---|
| uint32_t 数值 | 只检查可表示；working_context_tokens 额外要求非零（比例除数） |
| dialect | deepseek / qwen / glm / ollama / workbuddy；未知值启动失败 |
| 其它字段 | JSON 库忽略；端点和模型内容交实际使用方处理 |
| Workbuddy 已测配置 | endpoint=`https://www.workbuddy.cn/v2`，model=auto，dialect=workbuddy，api_key 为访问令牌；可用模型由提供方决定 |
| 派生计算 | 配置只保存原值；阶段超时、阈值与字节预算由消费者计算 |
| 凭据 | api_key 不进任务记录、系统日志、回执；打印时遮蔽，原文件由部署者保管 |

### 上下文预算

```text
working_context_tokens = 模型总窗口 × 80%（配置者填写）
压缩触发阈值 = working_context_tokens × eviction_trigger_percent / 100
四方向首轮投影最大字节数 = floor(working_context_tokens × 20% × 每 token 3 字节)
```

| 本次目标例 | 数值 |
|---|---:|
| 总窗口（1M=1,000,000） | 1,000,000 tokens |
| 活跃预算 | 800,000 tokens |
| 压缩比例 80% 的触发输入量 | 640,000 tokens |
| 四方向合计首轮最大字节数 | 480,000 字节（按 160,000 tokens 换算的展示估算） |

投影字节数是硬上限，不因上下文尚有余量或压缩比例改变而扩大。各组件的初始对象数量可在此上限内缩减或扩展，具体分配归 [overview](tools/overview.md#预算)。主机基线、账号不计入四方向上限；这不是完整请求的精确 token 计数。

不新增总窗口字段，不从压缩比例反算或再次缩减活跃预算。

## 范围之外

不做多端点切换、配置热重载、环境变量覆盖、命令行参数覆盖，也不提供默认配置生成。模型与方言的能力差异不做探测，见 [LLM](llm.md#方言)。
