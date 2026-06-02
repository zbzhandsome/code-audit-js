# NestJS — Recon reference

## 路由发现

NestJS 路由由装饰器驱动：

```ts
@Controller('users')
export class UsersController {
  @Get(':id')
  @UseGuards(AuthGuard)
  findOne(@Param('id') id: string) { ... }

  @Post()
  create(@Body() dto: CreateUserDto) { ... }
}
```

Recon 必须扫：
- `@Controller('prefix')` → 类级前缀
- `@Get|@Post|@Put|@Delete|@Patch|@All|@Head|@Options('subpath')` → 方法级
- 完整路径 = controller-prefix + method-subpath
- `@UseGuards(...)` 类级或方法级 → auth_middleware

## 微服务 / 队列

```ts
@MessagePattern('user.create')
handleUserCreate(@Payload() data) { ... }

@EventPattern('order.placed')
handleOrderPlaced(data) { ... }
```

→ source-map 类型 `microservice` / `queue`，input_sources = `payload`

## WebSocket / Server-Sent Events

```ts
@WebSocketGateway()
@SubscribeMessage('chat')
handleChat(@MessageBody() data) { ... }

@Sse('events')
events() { ... }
```

→ source-map 类型 `websocket` / `sse`

## GraphQL

```ts
@Resolver(() => User)
class UserResolver {
  @Query(() => User)
  @UseGuards(GqlAuthGuard)
  user(@Args('id') id: string) { ... }

  @Mutation(() => User)
  createUser(@Args('input') input: CreateUserInput) { ... }
}
```

→ source-map 类型 `graphql`

## DTO 验证（防御信号）

NestJS 大量使用 class-validator + class-transformer:

```ts
@ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })  // 全局或方法级

class CreateUserDto {
  @IsEmail() email: string;
  @MinLength(8) password: string;
}
```

`whitelist: true` 是 prototype_pollution 的强防御 — 多余字段被剥离。
但 `transform: true` 可能引入新风险（自动类型转换可能绕过 IsString 检查）。

## 守卫识别

```ts
@UseGuards(AuthGuard, RolesGuard)
```

按名字猜：
- `*AuthGuard` / `JwtAuthGuard` / `LocalAuthGuard` → 认证
- `*RolesGuard` / `*PermissionsGuard` → 授权
- `ThrottlerGuard` → 限速

如果 `@Controller` 类没有 `@UseGuards` 且方法也没有 → auth_bypass bucket。

## 拦截器 / 管道

`@UseInterceptors(...)` 通常做日志/cache，不计 auth。
`@UsePipes(ValidationPipe)` 是输入验证，记入 defense_present。
