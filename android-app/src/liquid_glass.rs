//! GLES 3 liquid-glass paint callback for eframe 0.33.3's Glow renderer.
//!
//! The callback samples the already-painted framebuffer with `glCopyTexSubImage2D`;
//! it never reads pixels back to the CPU. Add its `PaintCallback` after the background
//! widgets and before foreground icons/text. For a bar and its moving bubble, use one
//! `paint_layers_callback` call: it captures the original backdrop once, paints the bar,
//! then paints the bubble from that same capture rather than sampling the bar itself.
//! Keep one [`LiquidGlass`] instance so frames reuse the same GL resources.
//!
//! # Renderer contract verified against the pinned dependency
//! `egui_glow::Painter::intermediate_fbo()` returns `None` in egui_glow 0.33.3, and
//! its callback loop invokes `CallbackFn` while the destination framebuffer is bound.
//! This helper checks that read and draw framebuffer bindings still match that target.
//! It intentionally requires GLES 3.0 because the shader uses GLSL ES 3.00 and the
//! copy operation needs a current, non-multisampled readable color buffer.
//!
//! # Integration/lifetime
//! ```ignore
//! let glass = LiquidGlass::default();
//! let bar_style = GlassStyle::navigation_bar();
//! let bubble_style = GlassStyle::selected_bubble();
//! ui.painter().add(glass.paint_layers_callback(
//!     bar_rect,
//!     bar_style,
//!     Some((bubble_rect, bubble_style)),
//! ));
//! // In App::on_exit, while the supplied GL context is current:
//! glass.destroy(gl);
//! ```
//! The module is standalone and deliberately not registered from `lib.rs` here.
//! The app must call `destroy` from `on_exit`; call `invalidate_after_context_loss`
//! if EGL recreates its context before the app exits.

use std::sync::{Arc, Mutex};

use eframe::{
    egui::{self, emath::Rect, pos2, Vec2},
    egui_glow::{CallbackFn, Painter},
    glow::{self, HasContext},
};

/// Per-surface shader controls. All dimensions are egui points, not physical pixels.
#[derive(Clone, Copy, Debug)]
pub struct GlassStyle {
    /// Radii ordered top-left, top-right, bottom-right, bottom-left.
    pub corner_radii: [f32; 4],
    /// Depth of the refractive edge band.
    pub refraction_height: f32,
    /// Maximum inward sample displacement at the outer edge.
    pub refraction_amount: f32,
    /// Extra backdrop area copied around the surface; kept at least as large as refraction.
    pub capture_padding: f32,
    /// RGB glass tint in linear-ish display space, each component clamped to 0..1.
    pub tint: [f32; 3],
    /// Mix amount for the tint, 0..1.
    pub tint_amount: f32,
    /// Additive brightness offset, approximately -0.25..0.25.
    pub brightness: f32,
    /// Saturation multiplier; 1 keeps the source saturation.
    pub saturation: f32,
    /// Backdrop blur radius, using a small 3x3 GPU kernel.
    pub blur_radius: f32,
    /// Darkening strength along the inside edge, 0..1.
    pub inner_edge: f32,
    /// Specular highlight strength, 0..1.
    pub highlight: f32,
}

impl GlassStyle {
    /// Soft, bright navigation capsule for the peach/sky-blue reference palette.
    pub const fn navigation_bar() -> Self {
        Self {
            corner_radii: [36.0; 4],
            refraction_height: 16.0,
            refraction_amount: 12.0,
            capture_padding: 16.0,
            tint: [1.0, 0.94, 0.90],
            tint_amount: 0.22,
            brightness: 0.035,
            saturation: 1.24,
            blur_radius: 16.0,
            inner_edge: 0.17,
            highlight: 0.22,
        }
    }

    /// Selected navigation bubble: less blur, more local edge definition.
    pub const fn selected_bubble() -> Self {
        Self {
            corner_radii: [999.0; 4],
            refraction_height: 20.0,
            refraction_amount: 15.0,
            capture_padding: 20.0,
            tint: [1.0, 0.91, 0.83],
            tint_amount: 0.13,
            brightness: 0.025,
            saturation: 1.32,
            blur_radius: 3.0,
            inner_edge: 0.22,
            highlight: 0.34,
        }
    }

    fn normalized(self) -> Self {
        let clean = |value: f32, fallback: f32| {
            if value.is_finite() {
                value.max(0.0)
            } else {
                fallback
            }
        };
        let mut style = self;
        for radius in &mut style.corner_radii {
            *radius = clean(*radius, 0.0);
        }
        style.refraction_height = clean(style.refraction_height, 0.0).min(128.0);
        style.refraction_amount = clean(style.refraction_amount, 0.0).min(64.0);
        style.capture_padding = clean(style.capture_padding, 0.0)
            .max(style.refraction_amount)
            .min(64.0)
            .max(1.0);
        for component in &mut style.tint {
            *component = if component.is_finite() {
                component.clamp(0.0, 1.0)
            } else {
                1.0
            };
        }
        style.tint_amount = clean(style.tint_amount, 0.0).clamp(0.0, 1.0);
        style.brightness = if self.brightness.is_finite() {
            self.brightness.clamp(-0.25, 0.25)
        } else {
            0.0
        };
        style.saturation = clean(style.saturation, 1.0).clamp(0.0, 2.5);
        style.blur_radius = clean(style.blur_radius, 0.0).min(64.0);
        style.capture_padding = style
            .capture_padding
            .max(style.blur_radius * 0.75)
            .max(style.refraction_amount)
            .min(64.0);
        style.inner_edge = clean(style.inner_edge, 0.0).clamp(0.0, 1.0);
        style.highlight = clean(style.highlight, 0.0).clamp(0.0, 1.0);
        style
    }
}

/// Stateful GL resources for a single eframe Glow context.
#[derive(Clone, Default)]
pub struct LiquidGlass {
    gpu: Arc<Mutex<GpuState>>,
}

impl LiquidGlass {
    /// Creates a real backdrop callback. The callback rectangle is expanded for safe
    /// sampling, while the fragment shader only paints the supplied rounded surface.
    #[allow(dead_code)]
    pub fn paint_callback(&self, surface: Rect, style: GlassStyle) -> egui::PaintCallback {
        self.paint_layers_callback(surface, style, None)
    }

    /// Captures the background once, then paints the bar and optional moving bubble from
    /// that exact snapshot, so the bubble does not refract the bar drawn immediately below.
    pub fn paint_layers_callback(
        &self,
        bar: Rect,
        bar_style: GlassStyle,
        bubble: Option<(Rect, GlassStyle)>,
    ) -> egui::PaintCallback {
        let bar_style = bar_style.normalized();
        let bubble = bubble.map(|(rect, style)| (rect, style.normalized()));
        let padding = std::iter::once(bar_style.capture_padding)
            .chain(bubble.iter().map(|(_, style)| style.capture_padding))
            .fold(0.0_f32, f32::max);
        let callback_rect = bubble
            .map_or(bar, |(bubble_rect, _)| bar.union(bubble_rect))
            .expand(padding);
        let gpu = Arc::clone(&self.gpu);
        let callback = CallbackFn::new(move |info, painter| {
            render_layers(&gpu, info, painter, bar, bar_style, bubble);
        });
        egui::PaintCallback {
            rect: callback_rect,
            callback: Arc::new(callback),
        }
    }

    /// Returns the most recent initialization/target failure, if any.
    pub fn last_error(&self) -> Option<String> {
        self.gpu.lock().ok().and_then(|state| match &*state {
            GpuState::Failed(message) => Some(message.clone()),
            _ => None,
        })
    }

    /// Deletes GPU objects. Call from `App::on_exit` using its current GL context.
    pub fn destroy(&self, gl: &glow::Context) {
        let Ok(mut state) = self.gpu.lock() else {
            return;
        };
        let previous = std::mem::replace(&mut *state, GpuState::Uninitialized);
        if let GpuState::Ready(resources) = previous {
            unsafe {
                gl.delete_texture(resources.backdrop);
                gl.delete_program(resources.program);
            }
        }
    }

    /// Forget stale names after EGL context loss; do not call GL deletion on dead names.
    /// This drops Rust handles only; create the next callback with the new current context.
    #[allow(dead_code)]
    pub fn invalidate_after_context_loss(&self) {
        if let Ok(mut state) = self.gpu.lock() {
            *state = GpuState::Uninitialized;
        }
    }
}

#[derive(Clone, Debug)]
struct Uniforms {
    backdrop: glow::UniformLocation,
    capture_size: glow::UniformLocation,
    surface_rect: glow::UniformLocation,
    corner_radii: glow::UniformLocation,
    refraction_height: glow::UniformLocation,
    refraction_amount: glow::UniformLocation,
    tint: glow::UniformLocation,
    tint_amount: glow::UniformLocation,
    brightness: glow::UniformLocation,
    saturation: glow::UniformLocation,
    blur_radius: glow::UniformLocation,
    inner_edge: glow::UniformLocation,
    highlight: glow::UniformLocation,
}

struct GpuResources {
    program: glow::Program,
    backdrop: glow::Texture,
    texture_size: [i32; 2],
    uniforms: Uniforms,
}

enum GpuState {
    Uninitialized,
    Ready(GpuResources),
    Failed(String),
}

impl Default for GpuState {
    fn default() -> Self {
        Self::Uninitialized
    }
}

fn render_layers(
    shared: &Arc<Mutex<GpuState>>,
    info: egui::PaintCallbackInfo,
    painter: &Painter,
    bar: Rect,
    bar_style: GlassStyle,
    bubble: Option<(Rect, GlassStyle)>,
) {
    let gl = painter.gl().as_ref();
    let Ok(mut state) = shared.lock() else {
        log::error!("liquid glass: GL resource lock poisoned");
        return;
    };

    unsafe {
        // Capture exactly the state touched here. egui_glow prepares its own drawing
        // state after callbacks, but does not restore arbitrary callback state.
        let state_guard = GlStateGuard::capture(gl);
        let version = gl.version();
        if !version.is_embedded || version.major < 3 {
            *state = GpuState::Failed(format!(
                "liquid glass requires GLES 3.0; current context is {version:?}"
            ));
            drop(state_guard);
            return;
        }
        let expected = painter.intermediate_fbo();
        let draw_fbo = gl.get_parameter_framebuffer(glow::DRAW_FRAMEBUFFER_BINDING);
        let read_fbo = gl.get_parameter_framebuffer(glow::READ_FRAMEBUFFER_BINDING);
        if draw_fbo != expected || read_fbo != expected {
            *state = GpuState::Failed(format!(
                "liquid glass requires egui_glow's active read/draw target {:?}; found read={:?}, draw={:?}",
                expected, read_fbo, draw_fbo
            ));
            drop(state_guard);
            return;
        }
        if gl.get_parameter_i32(glow::SAMPLE_BUFFERS) > 0 {
            *state = GpuState::Failed(
                "liquid glass cannot copy a multisampled eframe target directly".to_owned(),
            );
            drop(state_guard);
            return;
        }

        // Texture allocation/parameter changes are confined to texture unit zero; the
        // guard captured its prior binding before this switch.
        gl.active_texture(glow::TEXTURE0);
        if matches!(&*state, GpuState::Uninitialized) {
            *state = match create_resources(gl) {
                Ok(resources) => GpuState::Ready(resources),
                Err(error) => GpuState::Failed(error),
            };
        }
        let GpuState::Ready(resources) = &mut *state else {
            drop(state_guard);
            return;
        };

        let capture = info.viewport_in_pixels();
        if capture.width_px <= 0 || capture.height_px <= 0 {
            drop(state_guard);
            return;
        }
        if capture.width_px > gl.get_parameter_i32(glow::MAX_TEXTURE_SIZE)
            || capture.height_px > gl.get_parameter_i32(glow::MAX_TEXTURE_SIZE)
        {
            *state = GpuState::Failed(format!(
                "liquid glass capture {}x{} exceeds GL_MAX_TEXTURE_SIZE",
                capture.width_px, capture.height_px
            ));
            drop(state_guard);
            return;
        }

        gl.bind_texture(glow::TEXTURE_2D, Some(resources.backdrop));
        // egui_glow's scissor is only for drawing the callback. The backdrop snapshot
        // needs the entire callback viewport, including the shader sampling margin.
        gl.disable(glow::SCISSOR_TEST);
        if resources.texture_size != [capture.width_px, capture.height_px] {
            gl.copy_tex_image_2d(
                glow::TEXTURE_2D,
                0,
                glow::RGBA8,
                capture.left_px,
                capture.from_bottom_px,
                capture.width_px,
                capture.height_px,
                0,
            );
            resources.texture_size = [capture.width_px, capture.height_px];
        } else {
            gl.copy_tex_sub_image_2d(
                glow::TEXTURE_2D,
                0,
                0,
                0,
                capture.left_px,
                capture.from_bottom_px,
                capture.width_px,
                capture.height_px,
            );
        }
        state_guard.restore_scissor(gl);

        gl.use_program(Some(resources.program));
        gl.uniform_1_i32(Some(&resources.uniforms.backdrop), 0);
        gl.disable(glow::DEPTH_TEST);
        gl.disable(glow::CULL_FACE);
        gl.disable(glow::STENCIL_TEST);
        gl.color_mask(true, true, true, true);
        gl.enable(glow::BLEND);
        gl.blend_equation_separate(glow::FUNC_ADD, glow::FUNC_ADD);
        gl.blend_func_separate(
            glow::ONE,
            glow::ONE_MINUS_SRC_ALPHA,
            glow::ONE_MINUS_DST_ALPHA,
            glow::ONE,
        );

        draw_surface(gl, resources, &info, &capture, bar, bar_style);
        if let Some((bubble_rect, bubble_style)) = bubble {
            draw_surface(gl, resources, &info, &capture, bubble_rect, bubble_style);
        }
        drop(state_guard);
    }
}

unsafe fn draw_surface(
    gl: &glow::Context,
    resources: &GpuResources,
    info: &egui::PaintCallbackInfo,
    capture: &egui::epaint::ViewportInPixels,
    surface: Rect,
    style: GlassStyle,
) {
    let surface_px = egui::epaint::ViewportInPixels::from_points(
        &surface,
        info.pixels_per_point,
        info.screen_size_px,
    );
    let surface_in_capture = [
        (surface_px.left_px - capture.left_px) as f32,
        (surface_px.top_px - capture.top_px) as f32,
        surface_px.width_px as f32,
        surface_px.height_px as f32,
    ];
    let scale = info.pixels_per_point;
    let radii = style.corner_radii.map(|radius| radius * scale);

    unsafe {
        gl.uniform_2_f32(
            Some(&resources.uniforms.capture_size),
            capture.width_px as f32,
            capture.height_px as f32,
        );
        gl.uniform_4_f32_slice(Some(&resources.uniforms.surface_rect), &surface_in_capture);
        gl.uniform_4_f32_slice(Some(&resources.uniforms.corner_radii), &radii);
        gl.uniform_1_f32(
            Some(&resources.uniforms.refraction_height),
            style.refraction_height * scale,
        );
        gl.uniform_1_f32(
            Some(&resources.uniforms.refraction_amount),
            style.refraction_amount * scale,
        );
        gl.uniform_3_f32(
            Some(&resources.uniforms.tint),
            style.tint[0],
            style.tint[1],
            style.tint[2],
        );
        gl.uniform_1_f32(Some(&resources.uniforms.tint_amount), style.tint_amount);
        gl.uniform_1_f32(Some(&resources.uniforms.brightness), style.brightness);
        gl.uniform_1_f32(Some(&resources.uniforms.saturation), style.saturation);
        gl.uniform_1_f32(
            Some(&resources.uniforms.blur_radius),
            style.blur_radius * scale,
        );
        gl.uniform_1_f32(Some(&resources.uniforms.inner_edge), style.inner_edge);
        gl.uniform_1_f32(Some(&resources.uniforms.highlight), style.highlight);
        gl.draw_arrays(glow::TRIANGLES, 0, 3);
    }
}

struct GlStateGuard<'a> {
    gl: &'a glow::Context,
    program: Option<glow::Program>,
    active_texture: u32,
    texture0: Option<glow::Texture>,
    sampler0: Option<glow::Sampler>,
    scissor_enabled: bool,
    scissor_box: [i32; 4],
    blend_enabled: bool,
    blend_src_rgb: i32,
    blend_dst_rgb: i32,
    blend_src_alpha: i32,
    blend_dst_alpha: i32,
    blend_equation_rgb: i32,
    blend_equation_alpha: i32,
    depth_enabled: bool,
    cull_enabled: bool,
    stencil_enabled: bool,
    color_mask: [bool; 4],
}

impl<'a> GlStateGuard<'a> {
    unsafe fn capture(gl: &'a glow::Context) -> Self {
        unsafe {
            let active_texture = gl.get_parameter_i32(glow::ACTIVE_TEXTURE) as u32;
            gl.active_texture(glow::TEXTURE0);
            let texture0 = gl.get_parameter_texture(glow::TEXTURE_BINDING_2D);
            let sampler0 = gl.get_parameter_sampler(glow::SAMPLER_BINDING);
            gl.active_texture(active_texture);
            let mut scissor_box = [0; 4];
            gl.get_parameter_i32_slice(glow::SCISSOR_BOX, &mut scissor_box);
            Self {
                gl,
                program: gl.get_parameter_program(glow::CURRENT_PROGRAM),
                active_texture,
                texture0,
                sampler0,
                scissor_enabled: gl.is_enabled(glow::SCISSOR_TEST),
                scissor_box,
                blend_enabled: gl.is_enabled(glow::BLEND),
                blend_src_rgb: gl.get_parameter_i32(glow::BLEND_SRC_RGB),
                blend_dst_rgb: gl.get_parameter_i32(glow::BLEND_DST_RGB),
                blend_src_alpha: gl.get_parameter_i32(glow::BLEND_SRC_ALPHA),
                blend_dst_alpha: gl.get_parameter_i32(glow::BLEND_DST_ALPHA),
                blend_equation_rgb: gl.get_parameter_i32(glow::BLEND_EQUATION_RGB),
                blend_equation_alpha: gl.get_parameter_i32(glow::BLEND_EQUATION_ALPHA),
                depth_enabled: gl.is_enabled(glow::DEPTH_TEST),
                cull_enabled: gl.is_enabled(glow::CULL_FACE),
                stencil_enabled: gl.is_enabled(glow::STENCIL_TEST),
                color_mask: gl.get_parameter_bool_array::<4>(glow::COLOR_WRITEMASK),
            }
        }
    }

    unsafe fn restore_scissor(&self, gl: &glow::Context) {
        unsafe {
            gl.scissor(
                self.scissor_box[0],
                self.scissor_box[1],
                self.scissor_box[2],
                self.scissor_box[3],
            );
            if self.scissor_enabled {
                gl.enable(glow::SCISSOR_TEST);
            } else {
                gl.disable(glow::SCISSOR_TEST);
            }
        }
    }
}

impl Drop for GlStateGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            self.gl.use_program(self.program);
            self.gl.active_texture(glow::TEXTURE0);
            self.gl.bind_texture(glow::TEXTURE_2D, self.texture0);
            self.gl.bind_sampler(0, self.sampler0);
            self.gl.active_texture(self.active_texture);
            self.gl.blend_equation_separate(
                self.blend_equation_rgb as u32,
                self.blend_equation_alpha as u32,
            );
            self.gl.blend_func_separate(
                self.blend_src_rgb as u32,
                self.blend_dst_rgb as u32,
                self.blend_src_alpha as u32,
                self.blend_dst_alpha as u32,
            );
            set_enabled(self.gl, glow::BLEND, self.blend_enabled);
            set_enabled(self.gl, glow::DEPTH_TEST, self.depth_enabled);
            set_enabled(self.gl, glow::CULL_FACE, self.cull_enabled);
            set_enabled(self.gl, glow::STENCIL_TEST, self.stencil_enabled);
            self.gl.color_mask(
                self.color_mask[0],
                self.color_mask[1],
                self.color_mask[2],
                self.color_mask[3],
            );
            self.restore_scissor(self.gl);
        }
    }
}

unsafe fn set_enabled(gl: &glow::Context, capability: u32, enabled: bool) {
    unsafe {
        if enabled {
            gl.enable(capability);
        } else {
            gl.disable(capability);
        }
    }
}

unsafe fn create_resources(gl: &glow::Context) -> Result<GpuResources, String> {
    unsafe {
        let version = gl.version();
        if !version.is_embedded || version.major < 3 {
            return Err(format!(
                "liquid glass requires GLES 3.0; current context is {version:?}"
            ));
        }

        let vertex = compile_shader(gl, glow::VERTEX_SHADER, VERTEX_SHADER)?;
        let fragment = match compile_shader(gl, glow::FRAGMENT_SHADER, FRAGMENT_SHADER) {
            Ok(shader) => shader,
            Err(error) => {
                gl.delete_shader(vertex);
                return Err(error);
            }
        };
        let program = match gl.create_program() {
            Ok(program) => program,
            Err(error) => {
                gl.delete_shader(vertex);
                gl.delete_shader(fragment);
                return Err(format!("liquid glass program creation failed: {error}"));
            }
        };
        gl.attach_shader(program, vertex);
        gl.attach_shader(program, fragment);
        gl.link_program(program);
        let linked = gl.get_program_link_status(program);
        let link_log = if linked {
            String::new()
        } else {
            gl.get_program_info_log(program)
        };
        gl.detach_shader(program, vertex);
        gl.detach_shader(program, fragment);
        gl.delete_shader(vertex);
        gl.delete_shader(fragment);
        if !linked {
            gl.delete_program(program);
            return Err(format!("liquid glass program link failed: {link_log}"));
        }

        let uniforms = match lookup_uniforms(gl, program) {
            Ok(uniforms) => uniforms,
            Err(error) => {
                gl.delete_program(program);
                return Err(error);
            }
        };
        let backdrop = match gl.create_texture() {
            Ok(texture) => texture,
            Err(error) => {
                gl.delete_program(program);
                return Err(format!("liquid glass texture creation failed: {error}"));
            }
        };
        gl.bind_texture(glow::TEXTURE_2D, Some(backdrop));
        gl.tex_parameter_i32(
            glow::TEXTURE_2D,
            glow::TEXTURE_MIN_FILTER,
            glow::LINEAR as i32,
        );
        gl.tex_parameter_i32(
            glow::TEXTURE_2D,
            glow::TEXTURE_MAG_FILTER,
            glow::LINEAR as i32,
        );
        gl.tex_parameter_i32(
            glow::TEXTURE_2D,
            glow::TEXTURE_WRAP_S,
            glow::CLAMP_TO_EDGE as i32,
        );
        gl.tex_parameter_i32(
            glow::TEXTURE_2D,
            glow::TEXTURE_WRAP_T,
            glow::CLAMP_TO_EDGE as i32,
        );
        Ok(GpuResources {
            program,
            backdrop,
            texture_size: [0, 0],
            uniforms,
        })
    }
}

unsafe fn compile_shader(
    gl: &glow::Context,
    kind: u32,
    source: &str,
) -> Result<glow::Shader, String> {
    unsafe {
        let shader = gl
            .create_shader(kind)
            .map_err(|error| format!("liquid glass shader creation failed: {error}"))?;
        gl.shader_source(shader, source);
        gl.compile_shader(shader);
        if gl.get_shader_compile_status(shader) {
            Ok(shader)
        } else {
            let log = gl.get_shader_info_log(shader);
            gl.delete_shader(shader);
            Err(format!("liquid glass shader compilation failed: {log}"))
        }
    }
}

unsafe fn lookup_uniforms(gl: &glow::Context, program: glow::Program) -> Result<Uniforms, String> {
    unsafe fn required(
        gl: &glow::Context,
        program: glow::Program,
        name: &str,
    ) -> Result<glow::UniformLocation, String> {
        unsafe {
            gl.get_uniform_location(program, name)
                .ok_or_else(|| format!("liquid glass shader is missing uniform {name}"))
        }
    }
    unsafe {
        Ok(Uniforms {
            backdrop: required(gl, program, "u_backdrop")?,
            capture_size: required(gl, program, "u_capture_size")?,
            surface_rect: required(gl, program, "u_surface_rect")?,
            corner_radii: required(gl, program, "u_corner_radii")?,
            refraction_height: required(gl, program, "u_refraction_height")?,
            refraction_amount: required(gl, program, "u_refraction_amount")?,
            tint: required(gl, program, "u_tint")?,
            tint_amount: required(gl, program, "u_tint_amount")?,
            brightness: required(gl, program, "u_brightness")?,
            saturation: required(gl, program, "u_saturation")?,
            blur_radius: required(gl, program, "u_blur_radius")?,
            inner_edge: required(gl, program, "u_inner_edge")?,
            highlight: required(gl, program, "u_highlight")?,
        })
    }
}

const VERTEX_SHADER: &str = r#"#version 300 es
precision highp float;
out vec2 v_uv;
void main() {
    // Oversized full-screen triangle: no VBO/VAO mutation is needed in the callback.
    vec2 p = vec2(float((gl_VertexID << 1) & 2), float(gl_VertexID & 2));
    v_uv = p;
    gl_Position = vec4(p * 2.0 - 1.0, 0.0, 1.0);
}
"#;

const FRAGMENT_SHADER: &str = r#"#version 300 es
precision highp float;
uniform sampler2D u_backdrop;
uniform vec2 u_capture_size;
uniform vec4 u_surface_rect;
uniform vec4 u_corner_radii;
uniform float u_refraction_height;
uniform float u_refraction_amount;
uniform vec3 u_tint;
uniform float u_tint_amount;
uniform float u_brightness;
uniform float u_saturation;
uniform float u_blur_radius;
uniform float u_inner_edge;
uniform float u_highlight;
in vec2 v_uv;
out vec4 out_color;

float corner_radius(vec2 p) {
    if (p.x < 0.0) {
        return p.y < 0.0 ? u_corner_radii.x : u_corner_radii.w;
    }
    return p.y < 0.0 ? u_corner_radii.y : u_corner_radii.z;
}

float rounded_rect_sd(vec2 p, vec2 half_size, float radius) {
    vec2 q = abs(p) - (half_size - vec2(radius));
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - radius;
}

vec2 rounded_rect_normal(vec2 p, vec2 half_size, float radius) {
    vec2 q = abs(p) - (half_size - vec2(radius));
    vec2 outside = max(q, 0.0);
    if (dot(outside, outside) > 0.0001) {
        return sign(p) * normalize(outside);
    }
    return sign(p) * (q.x > q.y ? vec2(1.0, 0.0) : vec2(0.0, 1.0));
}

vec4 backdrop(vec2 uv) {
    vec2 texel = vec2(1.0) / u_capture_size;
    vec2 step_uv = texel * (u_blur_radius * 0.5);
    vec4 c = texture(u_backdrop, uv) * 4.0;
    c += (texture(u_backdrop, uv + vec2(step_uv.x, 0.0))
        + texture(u_backdrop, uv - vec2(step_uv.x, 0.0))
        + texture(u_backdrop, uv + vec2(0.0, step_uv.y))
        + texture(u_backdrop, uv - vec2(0.0, step_uv.y))) * 2.0;
    c += texture(u_backdrop, uv + step_uv);
    c += texture(u_backdrop, uv - step_uv);
    c += texture(u_backdrop, uv + vec2(step_uv.x, -step_uv.y));
    c += texture(u_backdrop, uv + vec2(-step_uv.x, step_uv.y));
    return c * (1.0 / 16.0);
}

void main() {
    // Capture texture and egui positions are both top-left aligned here; GL's v axis
    // is flipped back to screen-down coordinates before evaluating the rounded SDF.
    vec2 pixel = vec2(v_uv.x, 1.0 - v_uv.y) * u_capture_size;
    vec2 local = pixel - u_surface_rect.xy;
    vec2 half_size = 0.5 * u_surface_rect.zw;
    vec2 centered = local - half_size;
    float radius = clamp(corner_radius(centered), 0.0, min(half_size.x, half_size.y));
    float sd = rounded_rect_sd(centered, half_size, radius);
    float coverage = 1.0 - smoothstep(-0.75, 0.75, sd);
    if (coverage <= 0.001) discard;

    vec2 normal = rounded_rect_normal(centered, half_size, radius);
    float inward = max(-sd, 0.0);
    float edge_t = clamp(1.0 - inward / max(u_refraction_height, 0.001), 0.0, 1.0);
    float displacement = (1.0 - sqrt(max(1.0 - edge_t * edge_t, 0.0))) * u_refraction_amount;
    vec2 sample_pixel = pixel - normal * displacement;
    vec2 sample_uv = vec2(sample_pixel.x / u_capture_size.x,
                          1.0 - sample_pixel.y / u_capture_size.y);
    sample_uv = clamp(sample_uv, vec2(0.5) / u_capture_size,
                      vec2(1.0) - vec2(0.5) / u_capture_size);

    vec3 color = backdrop(sample_uv).rgb;
    float luminance = dot(color, vec3(0.2126, 0.7152, 0.0722));
    color = mix(vec3(luminance), color, u_saturation);
    color = max(color + vec3(u_brightness), 0.0);
    color = mix(color, u_tint, u_tint_amount);

    float edge = exp(-inward / max(3.0, u_refraction_height * 0.22));
    color *= 1.0 - edge * u_inner_edge;
    float top_light = max(-normal.y, 0.0);
    float specular = exp(-abs(inward - 1.5) / 1.25) * top_light * u_highlight;
    color += vec3(specular);

    float alpha = clamp(coverage, 0.0, 1.0);
    out_color = vec4(color * alpha, alpha);
}
"#;

/// Critically damped navigation-bubble position, measured in tab slots.
#[derive(Clone, Copy, Debug)]
pub struct SpringBubble {
    position: f32,
    target: f32,
    velocity: f32,
    max_slot: f32,
    stiffness: f32,
    damping: f32,
}

impl SpringBubble {
    /// `item_count` must be the number of navigation items; zero is treated as one.
    pub fn new(initial_slot: f32, item_count: usize) -> Self {
        let max_slot = item_count.saturating_sub(1) as f32;
        let initial = if initial_slot.is_finite() {
            initial_slot.clamp(0.0, max_slot)
        } else {
            0.0
        };
        Self {
            position: initial,
            target: initial,
            velocity: 0.0,
            max_slot,
            stiffness: 1000.0,
            damping: 2.0 * 1000.0_f32.sqrt(),
        }
    }

    /// Set a destination; the position is reached by spring integration in `advance`.
    pub fn set_target(&mut self, slot: f32) {
        if slot.is_finite() {
            self.target = slot.clamp(0.0, self.max_slot);
        }
    }

    /// Track a drag target and seed the spring with the measured slot velocity.
    pub fn drag_to(&mut self, slot: f32, slots_per_second: f32) {
        self.set_target(slot);
        if slots_per_second.is_finite() {
            self.velocity = slots_per_second.clamp(-24.0, 24.0);
        }
    }

    /// Advance using seconds from the caller's frame clock; clamps large pauses and substeps.
    pub fn advance(&mut self, seconds: f32) -> f32 {
        if !seconds.is_finite() || seconds <= 0.0 {
            return self.position;
        }
        let total = seconds.min(0.05);
        let steps = (total / (1.0 / 120.0)).ceil().max(1.0) as usize;
        let dt = total / steps as f32;
        for _ in 0..steps {
            let acceleration =
                (self.target - self.position) * self.stiffness - self.velocity * self.damping;
            self.velocity += acceleration * dt;
            self.position += self.velocity * dt;
            if self.position <= 0.0 {
                self.position = 0.0;
                if self.velocity < 0.0 {
                    self.velocity = 0.0;
                }
            } else if self.position >= self.max_slot {
                self.position = self.max_slot;
                if self.velocity > 0.0 {
                    self.velocity = 0.0;
                }
            }
            if (self.target - self.position).abs() < 0.0005 && self.velocity.abs() < 0.01 {
                self.position = self.target;
                self.velocity = 0.0;
            }
        }
        self.position
    }

    pub fn position(&self) -> f32 {
        self.position
    }

    pub fn velocity(&self) -> f32 {
        self.velocity
    }
}

/// Compute a moving bubble rectangle. Fast swipes stretch it horizontally and compress it
/// vertically; the signed velocity also gives the integrator a live drag trail.
pub fn bubble_rect(
    bar: Rect,
    item_count: usize,
    slot_position: f32,
    inset: f32,
    overhang: f32,
    base_height: f32,
    slot_velocity: f32,
) -> Option<Rect> {
    if item_count == 0 || !bar.is_positive() {
        return None;
    }
    let inset = inset.max(0.0);
    let slot_width = ((bar.width() - inset * 2.0) / item_count as f32).max(0.0);
    if slot_width <= 0.0 {
        return None;
    }
    let slot = if slot_position.is_finite() {
        slot_position.clamp(0.0, (item_count - 1) as f32)
    } else {
        0.0
    };
    let velocity = if slot_velocity.is_finite() {
        slot_velocity
    } else {
        0.0
    };
    let deformation = (velocity.abs() * 0.018).clamp(0.0, 0.20);
    let base_width = slot_width + overhang.max(0.0) * 2.0;
    let width = base_width * (1.0 + deformation);
    let height = (base_height.max(1.0) * (1.0 - deformation * 0.52)).max(1.0);
    let center = pos2(
        bar.left() + inset + slot_width * (slot + 0.5),
        bar.center().y,
    );
    Some(Rect::from_center_size(center, Vec2::new(width, height)))
}
